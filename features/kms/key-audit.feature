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
  - Through KMS audit ports, committed local events can only be read or appended; no allocated byte range is truncated, rewritten, deleted, replaced, or reused
  - Reusing a committed stable audit-event identity with different content is rejected before any durable-store mutation; channel reads or cursor positioning are not durable-store mutations
  - The restricted policy-denial outbox uses one fixed versioned allocation extent per PolicyEvaluationId with immutable primary and recovery event and marker slots bound to that identity and the domain-separated canonical-event hash
  - A failed force acknowledgement proves neither that complete bytes are absent nor that they are durable; complete checksum-valid bytes are preserved and re-forced unchanged, while physically torn bytes are preserved but never selected
  - Only a successfully forced marker selecting a complete bound event establishes a committed policy-denial event; recovery itself returns no audit-port acknowledgement, and only a later exact retry may receive that acknowledgement
  - Capacity for the whole fixed allocation extent and every canonical bound is checked before mutation; illegal, exhausted, corrupt, unsafe, or unsupported local states fail closed
  - The policy-denial outbox requires an owner process directory with mode 0700, an owner process regular file with mode 0600 and link count one, no-follow stable file identity, and exclusive locking
  - POLICY_DENIED_OPERATION storage and replay belong to this feature; configured-policy reconciliation, KEY_POLICY_DENIED release, application success, and provider non-invocation belong to REQ-KMS-KEY-POLICY-005
  - Technical debt: the restricted local outbox is not WORM and does not protect against privileged filesystem mutation, deletion, truncation, rollback, or coordinated replacement
  - Audited signing initially covers only signContent with an EC_P256 key and SHA_256_WITH_ECDSA; signPrehashed remains a separate operation and requirement
  - Every accepted audited signContent command carries a dedicated non-derived SigningOperationId known to the caller before signing begins
  - The complete SigningOperationId binding is reserved in the encrypted signing-result journal before KEY_SIGNING_INTENT is durably committed
  - No signing provider is invoked before the matching KEY_SIGNING_INTENT is durably committed
  - Every accepted signing intent reaches one durable terminal success, definite failure, or outcome-uncertain result without re-signing under the same SigningOperationId
  - A successful signature or terminal typed failure is released only after the exact terminal result and its matching terminal audit event are durably committed
  - Exact retry replays the committed result and never invokes the signing provider again
  - Audit events contain no content, digest, signature, private material, provider secret, credential, or transport correlation data
  - The encrypted signing-result journal is separate from the audit outbox and is not an audit archive
  - The restricted local outbox and signing-result journal are not WORM and do not prevent privileged deletion, mutation, truncation, key theft, or coordinated rollback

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

  @functional-requirement @partial @adr-0006 @adr-0009 @adr-0011 @REQ-KMS-KEY-AUDIT-002
  Scenario: Successful audited content signing commits intent, exact result, and terminal evidence before release
    Given caller identity "certificate-service" is supplied by the trusted inbound application context
    And SigningOperationId "c2lnbmluZy1vcC0wMDAwMQ" identifies this logical signing command
    And an ENABLED key exists with algorithm EC_P256 and usage SIGN
    And the client content is the UTF-8 bytes of "hello-world"
    And a new durable local audit outbox and a new encrypted signing-result journal
    When the caller invokes signContent with the key's KeyHandle and SHA_256_WITH_ECDSA
    Then the encrypted journal durably reserves the complete operation binding and bounded terminal-result capacity
    And exactly one durable KEY_SIGNING_INTENT identifies the SigningOperationId, caller, KeyHandle, SIGN_CONTENT, and SHA_256_WITH_ECDSA
    And the journal reservation is durably committed before KEY_SIGNING_INTENT
    And KEY_SIGNING_INTENT is durably committed before the signing provider is invoked
    And the signing provider is invoked exactly once
    And the exact DER-encoded ECDSA-Sig-Value is durably committed in the encrypted journal
    And exactly one durable KEY_USED_FOR_SIGN identifies the same SigningOperationId and records SUCCESS and the completion timestamp
    And the terminal result is durably committed before KEY_USED_FOR_SIGN
    And the exact signature is released only after KEY_USED_FOR_SIGN is durably committed
    And neither audit event contains content, digest, signature, private material, provider secret, credential, or transport correlation data
    And reopening both durable stores yields the same operation, exact signature result, and two audit events unchanged

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010 @terminal-outcome-wire-token
  Scenario Outline: Infrastructure preserves stable signing terminal outcome tokens
    Given the semantic signing terminal outcome is "<outcome>"
    When infrastructure encodes and decodes the signing audit outcome
    Then the exact wire token is "<token>" and resolves to the same semantic outcome

    Examples:
      | outcome           | token             |
      | SUCCESS           | SUCCESS           |
      | FAILURE           | FAILURE           |
      | OUTCOME_UNCERTAIN | OUTCOME_UNCERTAIN |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010 @terminal-outcome-wire-token
  Scenario Outline: Infrastructure rejects noncanonical signing terminal outcome tokens
    Given the signing audit outcome token is "<token>"
    When infrastructure decodes the signing audit outcome
    Then the token is not recognized as a semantic signing terminal outcome

    Examples:
      | token              |
      | success             |
      | failure             |
      | outcome_uncertain   |
      | LEADING_SPACE       |
      | TRAILING_SPACE      |
      | SPACED_UNCERTAIN    |
      | UNCERTAIN           |
      | NULL                |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002 @terminal-success-result-copy
  Scenario: Preserve the exact signature in an immutable terminal success result
    Given the signing provider returned signature bytes "3006020101020101"
    When the provider input and an exposed terminal-result copy are mutated
    Then the terminal result still contains the original signature bytes
    And a missing provider signature is rejected with code "SIGNING_PROVIDER_INVALID_RESULT"

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002 @terminal-payload-caller-utf8
  Scenario: Reject malformed UTF-8 caller identity in a persisted signing result
    Given a signing terminal payload contains malformed UTF-8 in its caller identity field
    When the terminal payload decoder parses the signing result
    Then caller identity UTF-8 is rejected before a request binding is returned

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002 @terminal-caller-utf8-encoding
  Scenario: Reject malformed UTF-16 before encoding a signing caller identity
    Given the caller identity contains an unpaired high surrogate
    When infrastructure encodes the caller identity as a bounded UTF-8 field
    Then strict caller identity encoding fails with an IOException

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002 @REQ-KMS-KEY-AUDIT-010 @terminal-payload-fingerprint-length
  Scenario Outline: Reject signing request fingerprints that are not exactly 32 bytes
    Given a signing terminal payload contains a <length>-byte request fingerprint field
    When the terminal payload decoder parses the signing result
    Then request fingerprint length is rejected before a request binding is returned

    Examples:
      | length |
      | 31     |
      | 33     |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002 @terminal-intent-commitment-ascii
  Scenario: Reject a non-ASCII intent commitment before encoding a signing terminal payload
    Given the signing terminal payload has a non-ASCII intent commitment
    When infrastructure encodes the signing terminal result
    Then malformed intent commitment text is rejected before payload bytes are produced

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002 @REQ-KMS-KEY-AUDIT-010 @terminal-payload-ascii-decoding
  Scenario Outline: Reject non-ASCII bytes in persisted signing terminal fields
    Given a signing terminal payload contains a non-ASCII byte in the "<wireField>" field
    When the terminal payload decoder parses the signing result
    Then strict ASCII decoding rejects the "<wireField>" field before a request binding is returned

    Examples:
      | wireField         |
      | intent commitment |
      | operation kind    |
      | signing scheme    |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002 @REQ-KMS-KEY-AUDIT-010 @terminal-result-ascii-decoding
  Scenario: Reject non-ASCII failure-code bytes in a persisted signing result
    Given a persisted signing failure result contains a non-ASCII failure-code byte
    When the signing result decoder parses the result
    Then strict ASCII decoding rejects the failure code

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002
  Scenario: Preserve the exact 512-byte caller identity at fingerprint encoding
    Given the signing-request caller identity is 256 repetitions of "é"
    When infrastructure calculates the strict signing-request fingerprint
    Then a fingerprint is produced for the exact caller identity

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002
  Scenario: Reject an oversized caller identity before signing fingerprint creation
    Given the signing-request caller identity is 513 repetitions of "a"
    When infrastructure calculates the strict signing-request fingerprint
    Then caller identity encoding fails before a fingerprint is produced

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002
  Scenario: Reject malformed UTF-16 before signing fingerprint creation
    Given the signing-request caller identity contains an unpaired high surrogate
    When infrastructure calculates the strict signing-request fingerprint
    Then caller identity encoding fails before a fingerprint is produced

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

  @functional-requirement @implemented-and-validated @adr-0010 @REQ-KMS-KEY-AUDIT-003 @strict-destruction-caller-utf8
  Scenario: Reject malformed destruction caller identity before writing an audit frame
    Given the durable local outbox is initialized for strict caller-identity validation
    When the internal KMS audit publisher records a destruction event with an unpaired high surrogate in its caller identity
    Then strict audit serialization rejects the malformed caller identity
    And the durable outbox remains unchanged with no committed destruction event

  @functional-requirement @implemented-and-validated @adr-0009 @adr-0010 @REQ-KMS-KEY-AUDIT-005
  Scenario: Conflicting reuse of a committed audit-event identity preserves the durable local outbox
    Given the durable local outbox contains a committed KEY_DESTROYED event for KeyHandle "KH-001", caller "kms-operator", and destruction operation identity "destroy-001"
    And the durable local outbox bytes are recorded
    When the internal KMS audit publisher attempts to append a different KEY_DESTROYED event with destruction operation identity "destroy-001"
    Then the typed audit error "AUDIT_EVENT_IDENTITY_CONFLICT" is returned
    And exactly one committed KEY_DESTROYED event has destruction operation identity "destroy-001"
    And the durable local outbox bytes are unchanged
    And reopening the durable local outbox yields the original KEY_DESTROYED event unchanged

  @functional-requirement @implemented-and-validated @adr-0009 @REQ-KMS-KEY-AUDIT-005 @strict-destruction-operation-utf8
  Scenario: Reject malformed destruction operation identity before writing an audit frame
    Given the durable local outbox is initialized for strict operation-identity validation
    When the internal KMS audit publisher records a destruction event with an unpaired high surrogate in its operation identity
    Then strict audit serialization rejects the malformed operation identity
    And the durable outbox remains unchanged with no committed destruction event

  @functional-requirement @partial @adr-0009 @adr-0011 @REQ-KMS-KEY-AUDIT-006
  Scenario: A definite provider failure is durably terminal before its typed failure is released
    Given an accepted audited signContent operation has a durable KEY_SIGNING_INTENT
    And the signing provider will return the definite typed failure "SIGNING_PROVIDER_FAILURE" without a signature result
    When the signing provider is invoked
    Then the exact typed failure is durably committed in the encrypted signing-result journal
    And exactly one durable KEY_SIGNING_FAILED event records FAILURE for the same SigningOperationId
    And the failure result is committed before KEY_SIGNING_FAILED
    And the typed failure is released only after KEY_SIGNING_FAILED is durably committed
    And no signature is stored or released
    And retry replays the same typed failure without another provider invocation

  @functional-requirement @partial @adr-0009 @adr-0011 @REQ-KMS-KEY-AUDIT-007
  Scenario Outline: Restart recovery never re-signs across an audited signing crash window
    Given an audited signContent command has the same caller, KeyHandle, content, SHA_256_WITH_ECDSA, and SigningOperationId across retry
    When the KMS process stops <crashWindow>, both durable stores are reopened, and the exact command is retried
    Then recovery returns <recoveredOutcome>
    And the total number of signing-provider invocations is <totalProviderInvocations>
    And restart recovery performs no signing-provider invocation
    And exactly one terminal result and one matching terminal audit event exist whenever recovery reports a terminal outcome
    And no signature is released unless the successful terminal result and KEY_USED_FOR_SIGN are both durable

    Examples:
      | crashWindow                                                 | recoveredOutcome                    | totalProviderInvocations |
      | before the journal reservation is durably committed         | the exact successful result         | 1                        |
      | after journal reservation and before audit intent commit    | the exact successful result         | 1                        |
      | after audit intent commit and before provider entry         | SIGNING_OUTCOME_UNCERTAIN           | 0                        |
      | during provider execution before terminal-result commit     | SIGNING_OUTCOME_UNCERTAIN           | 1                        |
      | after provider success and before successful-result commit  | SIGNING_OUTCOME_UNCERTAIN           | 1                        |
      | during a torn successful-result write after durable intent  | SIGNING_OUTCOME_UNCERTAIN           | 1                        |
      | after successful-result commit and before KEY_USED_FOR_SIGN | the exact successful result         | 1                        |
      | after failure-result commit and before KEY_SIGNING_FAILED   | the exact typed provider failure    | 1                        |
      | after terminal audit commit and before response delivery    | the exact committed terminal result | 1                        |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-008
  Scenario: Response-loss retry replays the exact signature without re-signing
    Given an audited signContent operation has a committed successful result and matching KEY_USED_FOR_SIGN
    And the caller did not receive the original response
    And the exact DER signature bytes and durable-store bytes are recorded
    When the same authorized caller retries the exact command with the same SigningOperationId
    Then the KMS returns the exact recorded DER signature bytes
    And the signing provider is not invoked again
    And exactly one KEY_SIGNING_INTENT and one KEY_USED_FOR_SIGN exist
    And neither durable store is changed
    And reopening both stores preserves the same exact replay result

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-009
  Scenario Outline: Conflicting reuse of a SigningOperationId is rejected without side effects
    Given SigningOperationId "c2lnbmluZy1vcC0wMDAwMQ" is durably bound to caller "certificate-service", KeyHandle "KH-001", SIGN_CONTENT, SHA_256_WITH_ECDSA, and content "hello-world" with a committed terminal result
    And both durable-store byte sequences are recorded
    When a command reuses that SigningOperationId with a different <bindingField>
    Then the typed signing error "SIGNING_OPERATION_ID_CONFLICT" is returned
    And the signing provider is not invoked
    And the result-journal bytes are unchanged
    And the audit-outbox bytes are unchanged
    And reopening both stores yields the original binding and result unchanged

    Examples:
      | bindingField     |
      | caller           |
      | KeyHandle        |
      | original content |
      | operation type   |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010
  Scenario: The restricted signing-result journal encrypts and authenticates bounded replay data
    Given independent encryption and request-binding keys are supplied outside the journal, outbox, and custody directories
    And the restricted signing-result journal has owner-only access and finite frame and total-capacity limits
    When an audited signContent result is durably committed
    Then reopening the journal authenticates and returns the exact terminal result
    And the raw journal bytes contain none of the original content, raw content digest, caller identity, KeyHandle, or exact signature bytes
    And the journal contains no private material, provider secret, credential, transport correlation data, exception message, or stack trace
    And changing one authenticated frame byte causes the typed error "SIGNING_JOURNAL_INTEGRITY_FAILURE"
    And no signing provider is invoked after that integrity failure

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002
  Scenario: Reject malformed UTF-16 before signing-audit UTF-8 serialization
    Given the signing-audit caller identity contains an unpaired high surrogate
    When infrastructure encodes the bounded signing-audit UTF-8 field
    Then malformed signing-audit text is rejected before bytes are produced

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-002
  Scenario: Preserve exact multi-byte caller bytes in the signing-audit frame field
    Given the signing-audit caller identity is the exact Unicode value "München-🔐"
    When infrastructure encodes the bounded signing-audit UTF-8 field
    Then the signing-audit field contains exactly the original strict UTF-8 bytes

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010
  Scenario Outline: Reject malformed UTF-8 identity fields in a persisted signing terminal payload
    Given a restricted local terminal payload contains malformed UTF-8 in the "<identityField>" field
    When the restricted local signing journal decodes the terminal payload
    Then the parser fails closed with the typed signing error "SIGNING_JOURNAL_INTEGRITY_FAILURE"

    Examples:
      | identityField   |
      | caller identity |
      | KeyHandle        |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010
  Scenario Outline: Reject malformed UTF-16 before encoding restricted-local signing identities
    Given the restricted-local signing identity "<identityField>" contains an unpaired high surrogate
    When the restricted-local journal encodes that identity field as bounded UTF-8
    Then the local journal rejects malformed identity text before persistence

    Examples:
      | identityField   |
      | caller identity |
      | KeyHandle        |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010
  Scenario: Reject malformed UTF-8 key identifiers in persisted reservation metadata
    Given a restricted signing reservation metadata record contains malformed UTF-8 in its key identifier
    When infrastructure parses the restricted signing reservation metadata
    Then reservation metadata parsing fails closed with typed signing error "SIGNING_JOURNAL_INTEGRITY_FAILURE"

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010
  Scenario: Reject malformed UTF-16 before encoding a reservation key identifier
    Given the restricted signing reservation key identifier contains an unpaired high surrogate
    When infrastructure encodes restricted signing reservation metadata
    Then strict key identifier encoding fails before persistence

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010
  Scenario Outline: Reject invalid key identifiers before event-sourced reservation commitment
    Given the signing-result journal key identifier is described as "<identifierCase>"
    When event-sourcing infrastructure computes a fixed reservation commitment
    Then strict event-sourcing key identifier encoding fails with an IOException before commitment creation

    Examples:
      | identifierCase          |
      | 129 strict UTF-8 bytes   |
      | an unpaired high surrogate |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-010
  Scenario: Reject malformed UTF-8 key identifiers in event-sourced AAD
    Given an event-sourced signing-result AAD contains malformed UTF-8 in its key identifier
    When infrastructure parses the event-sourced AAD
    Then AAD parsing rejects the malformed key identifier with an IOException

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-011
  Scenario: Result-journal capacity exhaustion prevents provider invocation
    Given the encrypted signing-result journal cannot reserve the bounded terminal-result capacity for a new SigningOperationId
    And both durable-store byte sequences are recorded
    When the caller attempts audited signContent
    Then the typed signing error "SIGNING_JOURNAL_CAPACITY_EXHAUSTED" is returned
    And no KEY_SIGNING_INTENT is committed
    And the signing provider is not invoked
    And both durable stores remain unchanged

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-012
  Scenario: One exclusive local process lock covers the whole audited signing protocol
    Given independent KMS processes A and B target the same new encrypted signing-result journal and new durable local audit outbox
    And both processes use the same owner-only signing-journal OS lock
    And process A has audited signContent operation "c2lnbmluZy1vcC0wMDAwMQ" for KeyHandle "KH-001", content "alpha", and SHA_256_WITH_ECDSA
    And process B has audited signContent operation "c2lnbmluZy1vcC0wMDAwMg" for the same KeyHandle, content "beta", and SHA_256_WITH_ECDSA
    When process A acquires the exclusive OS lock before admission
    And process A durably commits its journal reservation and KEY_SIGNING_INTENT, then pauses before provider invocation
    And both durable-store byte sequences are recorded
    And process B attempts its different valid SigningOperationId while process A is paused
    Then process B receives the stable typed signing error "SIGNING_JOURNAL_LOCK_UNAVAILABLE"
    And process B fails before its authorization is evaluated or its signing provider is invoked
    And both durable-store byte sequences remain unchanged by process B
    And after process B exits, process A remains the sole lock owner
    When process A resumes the audited signing protocol
    Then process A's signing provider is invoked exactly once
    And process A's exact DER-encoded ECDSA-Sig-Value is durably committed in the encrypted journal
    And the matching KEY_USED_FOR_SIGN terminal audit event is durably committed after the exact result
    And process A releases the exact signature response only after both commits while still holding the exclusive OS lock
    And process A releases the OS lock only after releasing the response
    And reopening the journal yields only process A's reservation and exact terminal result, with no record for process B
    And reopening the audit outbox yields only process A's KEY_SIGNING_INTENT and KEY_USED_FOR_SIGN, with no event for process B

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-013
  Scenario: Missing independent journal key material blocks new audited signing admission
    Given a new audited signContent command has not been admitted
    And the external journal key provider cannot supply at least one required independent AES-256-GCM or request-binding HMAC key
    And both durable-store byte sequences are recorded
    When the caller attempts the new audited signContent command
    Then the stable typed signing error "SIGNING_JOURNAL_KEY_UNAVAILABLE" is returned
    And the error occurs before any durable journal reservation or KEY_SIGNING_INTENT
    And the signing provider is not invoked
    And both durable stores remain unchanged
    And the returned error contains no key material, provider credential, provider-specific detail, exception message, or stack trace

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-014
  Scenario Outline: Audit commit failure preserves the exact recoverable state at each signing boundary
    Given a new audited signContent command and two available durable stores
    And the signing provider would return one exact DER-encoded ECDSA-Sig-Value
    And the audit outbox fails to durably commit <failedAuditCommit>
    When the caller invokes the audited signContent command
    Then the stable typed signing error "SIGNING_AUDIT_COMMIT_FAILURE" is returned
    And no signature is released
    And the signing provider has been invoked <initialProviderInvocations> times
    And the encrypted journal contains <initialJournalState>
    And the audit outbox contains <initialAuditState>
    When audit availability is restored and authorized recovery retries the exact operation
    Then authorized recovery <recoveryBehavior>
    And the exact provider result is released only after its KEY_USED_FOR_SIGN is durable
    And the total number of signing-provider invocations is 1
    And the encrypted journal contains exactly one reservation and the exact successful result
    And the audit outbox contains exactly one KEY_SIGNING_INTENT and one KEY_USED_FOR_SIGN
    And no signing-provider invocation occurs after an exact provider result is durable

    Examples:
      | failedAuditCommit                                      | initialProviderInvocations | initialJournalState                                      | initialAuditState                                      | recoveryBehavior                                                                                                         |
      | KEY_SIGNING_INTENT after the durable reservation       | 0                          | one durable reservation and no terminal result          | no KEY_SIGNING_INTENT and no terminal audit event       | commits the missing KEY_SIGNING_INTENT, performs the first provider invocation, and commits the exact result and KEY_USED_FOR_SIGN |
      | KEY_USED_FOR_SIGN after the exact successful result    | 1                          | one durable reservation and the exact successful result | one KEY_SIGNING_INTENT and no terminal audit event      | appends only the missing KEY_USED_FOR_SIGN and performs no provider invocation                                           |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-015
  Scenario: Missing historical decryption key fails exact success replay closed without re-signing
    Given an audited signContent operation has a committed exact successful result and matching KEY_USED_FOR_SIGN
    And the same authorized caller retries the exact command with the same SigningOperationId
    And the required historical AES-256-GCM decryption key is unavailable from the test external journal key provider
    And both durable-store byte sequences are recorded
    And the test key provider models only the external port boundary and makes no production key-custody claim
    When the KMS attempts exact result replay
    Then the stable typed signing error "SIGNING_RESULT_REPLAY_UNAVAILABLE" is returned
    And no signature is released
    And the signing provider is not invoked
    And neither durable store is changed
    And the replay-unavailable error grants no permission to re-sign
    When the exact historical AES-256-GCM key is restored and the exact retry is repeated
    Then the KMS returns signature bytes identical to the original successful result
    And the signing provider remains uninvoked across both retries
    And neither durable store is changed

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-016
  Scenario Outline: Restart distinguishes failed force acknowledgement from a physically torn result-journal write
    Given one exact audited signContent command whose provider returns one exact DER-encoded ECDSA-Sig-Value
    And the process stops after <journalWriteOutcome>
    And immediately before restart <preRestartState>
    And no terminal audit event is durable and no response has been released
    When both durable stores are reopened and the exact command is retried
    Then recovery <recoveryDisposition>
    And recovery scanning and durability establishment invoke no signing provider
    And <providerBehavior>
    And the total number of signing-provider invocations is <totalProviderInvocations>
    And the exact retry returns <retryOutcome>
    And no possibly durable result-journal bytes are truncated, deleted, replaced, or rewritten
    And the only committed terminal result is <terminalResult>
    And the only terminal audit event is <terminalAuditEvent>, committed after and matching that exact terminal result

    Examples:
      | journalWriteOutcome                                                                                             | preRestartState                                                                                      | recoveryDisposition                                                                                                                                                                           | providerBehavior                                                                                        | totalProviderInvocations | retryOutcome                                                               | terminalResult                        | terminalAuditEvent                |
      | complete reservation bytes are written but the reservation force reports failure                               | no KEY_SIGNING_INTENT exists and the provider has been invoked 0 times                               | establishes the unchanged complete reservation durably by re-forcing it, then permits the exact pre-intent command to continue                                                                | the pre-intent exact-command continuation invokes the provider once after KEY_SIGNING_INTENT is durable | 1                        | the exact signature from the one provider invocation                       | the exact successful signature result | one matching KEY_USED_FOR_SIGN    |
      | the reservation write is physically torn                                                                       | the torn reservation evidence remains, no KEY_SIGNING_INTENT exists, and the provider has been invoked 0 times | uses pre-reserved immutable recovery state to preserve the torn evidence and safely abandon only the uncommitted reservation, then establishes a separate durable reservation for exact retry | the pre-intent exact-command continuation invokes the provider once after KEY_SIGNING_INTENT is durable | 1                        | the exact signature from the one provider invocation                       | the exact successful signature result | one matching KEY_USED_FOR_SIGN    |
      | complete successful terminal-result bytes are written after one provider invocation but force reports failure | KEY_SIGNING_INTENT is durable and the provider has been invoked 1 time                                | validates and re-forces the unchanged exact successful result, then appends the missing KEY_USED_FOR_SIGN                                                                                      | neither recovery nor retry invokes the provider                                                        | 1                        | the exact signature bytes written before the failed force acknowledgement | the exact successful signature result | one matching KEY_USED_FOR_SIGN    |
      | the successful terminal-result write is physically torn after one provider invocation                          | KEY_SIGNING_INTENT is durable, the torn result evidence remains, and the provider has been invoked 1 time       | preserves the torn evidence, commits SIGNING_OUTCOME_UNCERTAIN in pre-reserved recovery capacity, and appends KEY_SIGNING_OUTCOME_UNCERTAIN                                                     | neither recovery nor retry invokes the provider                                                        | 1                        | SIGNING_OUTCOME_UNCERTAIN and no signature                                  | SIGNING_OUTCOME_UNCERTAIN              | one KEY_SIGNING_OUTCOME_UNCERTAIN |

  @functional-requirement @partial @adr-0011 @REQ-KMS-KEY-AUDIT-017
  Scenario: One initial request time binds audited signing without changing retry identity
    Given the injected application clock returns "2026-07-15T10:15:30Z" for initial admission and "2026-07-15T10:15:31Z" for completion
    And a new audited signContent command from caller "certificate-service"
    When the caller completes the audited signing operation successfully
    Then exactly one initial request time "2026-07-15T10:15:30Z" is captured before journal reservation
    And the durable reservation metadata, KEY_SIGNING_INTENT, exact terminal-result commitment context, and KEY_USED_FOR_SIGN bind that identical initial request time
    And KEY_USED_FOR_SIGN records completion time "2026-07-15T10:15:31Z", strictly after the initial request time
    And neither the captured initial request time nor a retry's current time contributes to the request-binding HMAC over caller-supplied request identity
    And raw journal bytes expose no original content, raw content digest, caller identity, KeyHandle, or exact signature bytes
    And neither audit event contains content, digest, signature, private material, provider secret, credential, or transport correlation data
    And both durable-store byte sequences are recorded
    When the injected clock advances and the same authorized caller retries the exact command
    Then the exact result is replayed with the original initial and completion times unchanged
    And the signing provider is not invoked again
    And neither durable store is changed
    When a different caller retries the same SigningOperationId after the clock advances again
    Then the typed signing error "SIGNING_OPERATION_ID_CONFLICT" is returned independently of the current time
    And the signing provider is not invoked
    And neither durable store is changed

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0012 @REQ-KMS-KEY-AUDIT-004
  Rule: Preserve canonical policy-denial evidence through a bounded local crash protocol

    Background:
      Given caller identity "certificate-service" is supplied by the trusted inbound application context without claiming authentication
      And this canonical policy-denial event is constructed from:
        | field               | value                                            |
        | eventType           | POLICY_DENIED_OPERATION                          |
        | PolicyEvaluationId  | ZXZhbHVhdGlvbi0wMDAwMQ                           |
        | KeyHandle           | a2V5LWhhbmRsZS0wMDAwMQ                           |
        | callerIdentity      | certificate-service                              |
        | policyOperation     | SIGN_CONTENT                                     |
        | PolicyId            | cG9saWN5LTAwMDAwMDAwMQ                           |
        | PolicyVersion       | 1                                                |
        | denyingRuleIds      | cnVsZS1kZW55LS0wMDAwMg, cnVsZS1kZW55LS0wMDAwMQ |
        | originalTimestamp   | 2026-07-16T10:15:30.123456789Z                   |
        | outcome             | DENIED                                           |

    Scenario: Commit one canonical secret-minimized event in a fixed immutable identity extent
      Given a new restricted local policy-denial outbox without external immutable or WORM assurance
      And outbox format 2 has an 8-byte header, a 16-MiB maximum, and strict canonical UTF-8
      And each identity extent has one 128-byte allocation, one 4096-byte primary event slot, one 128-byte primary marker slot, one 4096-byte recovery event slot, and one 128-byte recovery marker slot in that order
      When the policy-denial audit port commits the canonical event
      Then the complete extent capacity is admitted before its allocation is written
      And the versioned allocation is forced before any event or marker write
      And the allocation binds PolicyEvaluationId "ZXZhbHVhdGlvbi0wMDAwMQ" and the domain-separated SHA-256 hash of the canonical event
      And the primary event is complete and forced before the primary marker is written and forced
      And the marker selects the primary event and binds the exact allocation, event slot, and canonical-event hash
      And no recovery slot or byte outside the allocated extent is written
      And exactly one committed event has PolicyEvaluationId "ZXZhbHVhdGlvbi0wMDAwMQ"
      And its canonical serialization contains exactly ten unsigned-length-prefixed UTF-8 name and value pairs in this order:
        | field               | canonical value                                  |
        | eventType           | POLICY_DENIED_OPERATION                          |
        | PolicyEvaluationId  | ZXZhbHVhdGlvbi0wMDAwMQ                           |
        | KeyHandle           | a2V5LWhhbmRsZS0wMDAwMQ                           |
        | callerIdentity      | certificate-service                              |
        | policyOperation     | SIGN_CONTENT                                     |
        | PolicyId            | cG9saWN5LTAwMDAwMDAwMQ                           |
        | PolicyVersion       | 1                                                |
        | denyingRuleIds      | cnVsZS1kZW55LS0wMDAwMQ, cnVsZS1kZW55LS0wMDAwMg |
        | originalTimestamp   | 2026-07-16T10:15:30.123456789Z                   |
        | outcome             | DENIED                                           |
      And the input rule IDs are serialized once each in ascending canonical PolicyRuleId order
      And the original Instant retains all 123456789 nanoseconds without truncation
      And caller identity is at most 512 strict UTF-8 bytes, denyingRuleIds contains at most 64 canonical IDs, and the complete canonical event is at most 4000 bytes
      And the event contains no content, digest, plaintext, ciphertext, signature, exact provider result, private or secret material, seed, provider secret, credential, token, approval artifact, SigningOperationId, signing algorithm, free-form policy expression, rule text, parser or configuration-source detail, provider or backend detail, native code, exception message, stack trace, transport data, network identifier, trace ID, or span ID
      And the owner process directory has mode 0700 and the owner process regular outbox file has mode 0600 and link count one
      And reopening yields the same event, allocation, canonical bytes, selected marker, and complete outbox bytes unchanged
      And this local evidence claims no external immutable or WORM storage, privileged-mutation resistance, rollback resistance, authentication, delivery, retention, production readiness, certification, or compliance

    Scenario: Replay the exact canonical event without another durable-store mutation
      Given the canonical event is committed and its complete outbox bytes, timestamp, write count, and force count are recorded
      When the audit port receives the exact canonical event again
      Then it acknowledges the existing durable commitment without an allocation, event, or marker write or force
      And exactly one event remains with the original timestamp and canonical bytes unchanged
      And reopening yields the complete outbox bytes unchanged

    Scenario Outline: Reject every conflicting canonical binding before durable-store mutation
      Given the canonical event is committed and its complete outbox bytes, write count, and force count are recorded
      When the audit port receives the same PolicyEvaluationId with a different <bindingField>
      Then the stable error "POLICY_EVALUATION_ID_CONFLICT" is returned before any allocation, event, or marker write or force
      And channel reads or cursor positioning are not reported as durable-store mutation
      And the conflicting event is neither appended nor substituted
      And reopening yields only the original canonical event and complete outbox bytes unchanged

      Examples:
        | bindingField       |
        | KeyHandle          |
        | callerIdentity     |
        | policyOperation    |
        | PolicyId           |
        | PolicyVersion      |
        | denyingRuleIds     |
        | originalTimestamp  |

    Scenario Outline: Re-force a complete frame unchanged after force acknowledgement fails
      Given <earlierState>
      And the <completeFrame> and every later slot are empty
      When <completeFrame> is written completely but its force acknowledgement fails
      Then the audit port returns "POLICY_DENIAL_AUDIT_COMMIT_FAILURE" without acknowledging a durable commitment
      And the complete checksum-valid frame remains byte-for-byte unchanged
      When the process ends and the outbox is reopened for recovery
      Then recovery validates the allocation identity, canonical-event hash, frame checksum, selected slot, and marker bindings before mutation
      And recovery <recoveryAction>
      And recovery returns no audit-port acknowledgement
      And exactly one committed canonical event is selected by the <committingMarker>
      When the audit port later receives the exact canonical event again
      Then only that later exact retry acknowledges the durable commitment
      And the retry performs no allocation, event, or marker write or force
      And no frame is truncated, rewritten, deleted, replaced, or reused

      Examples:
        | earlierState                                                                                          | completeFrame         | recoveryAction                                                                                       | committingMarker |
        | the allocation is durably forced                                                                      | primary event frame   | re-forces the unchanged primary event, then writes and forces the previously empty primary marker   | primary marker   |
        | the allocation and primary event are durably forced                                                   | primary marker frame  | re-forces the unchanged primary marker without writing another event or marker                      | primary marker   |
        | the allocation is durable, the torn primary event is preserved, and the primary marker is empty       | recovery event frame  | re-forces the unchanged recovery event, then writes and forces the previously empty recovery marker | recovery marker  |
        | the allocation and primary event are durable, the torn primary marker is preserved, and the recovery event is empty | recovery marker frame | re-forces the unchanged recovery marker without writing another event or marker                     | recovery marker  |

    Scenario Outline: Preserve a physically torn primary frame and commit through its recovery slot
      Given the allocation is durable
      And <earlierState>
      And the <tornFrame> and every later slot are empty
      When the write of the <tornFrame> is physically torn
      Then the audit port returns "POLICY_DENIAL_AUDIT_COMMIT_FAILURE" without acknowledging a durable commitment
      And the torn bytes remain in their original fixed slot
      When the process ends and the outbox is reopened for recovery
      Then recovery classifies the primary frame as torn rather than complete
      And recovery <recoveryAction>
      And the recovery marker selects <selectedEvent> and binds the exact allocation and canonical-event hash
      And recovery returns no audit-port acknowledgement
      When the audit port later receives the exact canonical event again
      Then only that later exact retry acknowledges the durable commitment without another durable-store mutation
      And the torn frame is never selected, truncated, rewritten, deleted, replaced, or reused

      Examples:
        | earlierState                                                  | tornFrame      | recoveryAction                                                                                           | selectedEvent  |
        | no event or marker has been written                           | primary event  | writes and forces the exact event in the recovery event slot, then writes and forces the recovery marker | recovery event |
        | the complete primary event was written and durably forced     | primary marker | leaves the recovery event slot empty, then writes and forces the recovery marker                         | primary event  |

    Scenario Outline: Never treat complete non-prefix event-frame corruption as a recoverable tear
      Given the allocation is durable
      And <precedingState>
      And the <eventSlot> contains a complete 4096-byte event frame with <corruption>
      And every later slot is empty
      And the complete outbox bytes, write count, and force count are recorded
      When a new audit port attempts to reopen the outbox and retry the exact canonical event
      Then the audit port returns "POLICY_DENIAL_AUDIT_COMMIT_FAILURE" without acknowledging a durable commitment
      And the complete frame corruption is rejected as non-prefix corruption rather than treated as empty or true prefix-torn
      And no recovery event or marker write, force, selection, or commitment occurs
      And the write count and force count remain unchanged
      And reopening again yields the complete outbox bytes unchanged
      And no extent or slot is truncated, rewritten, deleted, replaced, skipped, or reused

      Examples:
        | precedingState                                                                   | eventSlot            | corruption                                                                                                     |
        | no primary event or marker has been written                                      | primary event slot   | invalid event magic                                                                                            |
        | no primary event or marker has been written                                      | primary event slot   | unsupported event-frame version                                                                                |
        | no primary event or marker has been written                                      | primary event slot   | fixed frame length other than 4096                                                                              |
        | no primary event or marker has been written                                      | primary event slot   | copy ordinal other than the primary ordinal                                                                     |
        | no primary event or marker has been written                                      | primary event slot   | canonicalLength zero                                                                                            |
        | no primary event or marker has been written                                      | primary event slot   | canonicalLength greater than 4000                                                                               |
        | no primary event or marker has been written                                      | primary event slot   | canonicalLength inconsistent with the complete canonical bytes                                                  |
        | no primary event or marker has been written                                      | primary event slot   | canonical-event hash mismatch with the frame checksum recomputed for the modified complete frame               |
        | no primary event or marker has been written                                      | primary event slot   | a nonzero incorrect frame checksum                                                                              |
        | no primary event or marker has been written                                      | primary event slot   | nonzero padding after the encoded frame                                                                         |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | invalid event magic                                                                                            |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | unsupported event-frame version                                                                                |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | fixed frame length other than 4096                                                                              |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | copy ordinal other than the recovery ordinal                                                                    |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | canonicalLength zero                                                                                            |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | canonicalLength greater than 4000                                                                               |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | canonicalLength inconsistent with the complete canonical bytes                                                  |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | canonical-event hash mismatch with the frame checksum recomputed for the modified complete frame               |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | a nonzero incorrect frame checksum                                                                              |
        | the primary event is true prefix-torn and the primary marker is empty             | recovery event slot  | nonzero padding after the encoded frame                                                                         |

    Scenario Outline: Fail closed for each complete marker binding corruption
      Given the allocation is durable
      And <precedingState>
      And a complete checksum-valid <markerSlot> is derived for the <selectedEventSlot> but has <bindingCorruption>
      And every later slot is empty
      And the complete outbox bytes, write count, and force count are recorded
      When a new audit port attempts to reopen the outbox and retry the exact canonical event
      Then the audit port returns "POLICY_DENIAL_AUDIT_COMMIT_FAILURE" without acknowledging a durable commitment
      And the complete marker binding is rejected as corrupt rather than treated as empty or true prefix-torn
      And no recovery event or marker write, force, selection, or commitment occurs
      And the write count and force count remain unchanged
      And reopening again yields the complete outbox bytes unchanged
      And no extent or slot is truncated, rewritten, deleted, replaced, skipped, or reused

      Examples:
        | precedingState                                                                                  | markerSlot            | selectedEventSlot    | bindingCorruption                                                                  |
        | the primary event is complete and durable                                                       | primary marker slot   | primary event slot   | an allocation-frame binding that does not hash the exact allocation                 |
        | the primary event is complete and durable                                                       | primary marker slot   | primary event slot   | a selected-slot ordinal that does not identify the permitted complete event         |
        | the primary event is complete and durable                                                       | primary marker slot   | primary event slot   | an event-frame binding that does not hash the exact selected frame and canonical hash |
        | the primary event is true prefix-torn, the primary marker is empty, and the recovery event is complete and durable | recovery marker slot | recovery event slot | an allocation-frame binding that does not hash the exact allocation                 |
        | the primary event is true prefix-torn, the primary marker is empty, and the recovery event is complete and durable | recovery marker slot | recovery event slot | a selected-slot ordinal that does not identify the permitted complete event         |
        | the primary event is true prefix-torn, the primary marker is empty, and the recovery event is complete and durable | recovery marker slot | recovery event slot | an event-frame binding that does not hash the exact selected frame and canonical hash |

    Scenario Outline: Fail closed for an illegal, exhausted, or corrupt identity extent
      Given the outbox contains <unsafeState>
      And all outbox bytes, write counts, and force counts are recorded
      When the outbox is reopened or the canonical event is requested
      Then the audit port returns "POLICY_DENIAL_AUDIT_COMMIT_FAILURE"
      And no event from the affected or any later extent is acknowledged as committed
      And no allocation, event, or marker is written or forced
      And every complete, true prefix-torn, corrupt, empty, and unallocated byte remains unchanged
      And no extent or slot is truncated, rewritten, deleted, replaced, skipped, or reused

      Examples:
        | unsafeState                                                                                       |
        | an unsupported outbox header version                                                              |
        | an unsupported extent format version                                                              |
        | a true prefix-torn allocation                                                                      |
        | a complete allocation with an invalid checksum                                                     |
        | an allocation whose PolicyEvaluationId does not bind the requested event                           |
        | an allocation whose canonical-event hash does not bind the requested event                         |
        | a marker selecting an empty event slot                                                              |
        | a marker selecting a true prefix-torn event slot                                                    |
        | a marker selecting a structurally corrupt complete event slot                                       |
        | two allocations for the same PolicyEvaluationId                                                    |
        | non-zero data outside a fixed extent or after an unfinished extent                                 |
        | primary and recovery event slots that are both true prefix-torn                                    |
        | primary and recovery event slots that are both structurally corrupt and complete                   |
        | primary and recovery marker slots that are both true prefix-torn                                   |
        | primary and recovery marker slots that are both structurally corrupt and complete                  |
        | primary and recovery markers that validly select different event slots                             |
        | a recovery marker present before the primary path is proved unusable                               |

    Scenario: Refuse an extent that cannot fit before mutating the bounded outbox
      Given fewer than 8576 bytes remain before the 16-MiB outbox maximum
      And the complete outbox bytes, write count, and force count are recorded
      When the audit port receives a fresh canonical PolicyEvaluationId and event
      Then the audit port returns "POLICY_DENIAL_AUDIT_COMMIT_FAILURE" before writing or forcing an allocation, event, or marker
      And no partial extent or reusable hole is created
      And the complete outbox bytes remain unchanged after reopen

    Scenario: Preserve caller identity at the exact strict UTF-8 size limit
      Given the canonical caller identity is exactly 512 strict UTF-8 bytes
      And a new restricted local policy-denial outbox without external immutable or WORM assurance
      When the policy-denial audit port commits the canonical event
      Then exactly one committed event has PolicyEvaluationId "ZXZhbHVhdGlvbi0wMDAwMQ"
      And the committed caller identity remains byte-for-byte unchanged at exactly 512 strict UTF-8 bytes

    Scenario Outline: Reject caller identity outside the strict canonical UTF-8 bound
      Given callerIdentity is described as <invalidCallerIdentity> without embedding it in this feature file
      And the complete outbox bytes, write count, and force count are recorded
      When policy-denial event admission attempts strict canonical UTF-8 encoding
      Then the event is rejected as invalid before any allocation, event, or marker write or force
      And no replacement character is substituted into canonical bytes or a canonical-event hash
      And the complete outbox bytes remain unchanged after reopen

      Examples:
        | invalidCallerIdentity                                           |
        | one unpaired UTF-16 high surrogate                              |
        | one unpaired UTF-16 low surrogate                               |
        | a low surrogate followed by a high surrogate in reverse order   |
        | 513 strict UTF-8 bytes                                          |

    Scenario Outline: Fail closed when the restricted local filesystem boundary is unsafe or unsupported
      Given the policy-denial outbox path has <boundaryFailure>
      And any existing target bytes are recorded
      When the restricted local outbox is created or reopened
      Then the audit port returns "POLICY_DENIAL_AUDIT_COMMIT_FAILURE"
      And no policy-denial event is acknowledged or exposed
      And no symlink target, hardlink target, unsupported object, or existing outbox byte is mutated

      Examples:
        | boundaryFailure                                                        |
        | a directory symbolic link                                              |
        | an outbox symbolic link                                                |
        | a regular outbox file with more than one hard link                     |
        | a non-regular outbox object                                             |
        | a directory or outbox owner different from the process owner           |
        | unavailable POSIX owner or mode inspection                             |
        | unavailable no-follow stable file-identity inspection                  |
        | unavailable hardlink-count inspection                                  |
        | unavailable exclusive file locking                                     |
