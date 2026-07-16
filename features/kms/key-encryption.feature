@kms @key-encryption @adr-0006
Feature: Bounded Provider-Neutral AES-256-GCM Encryption

  Ability:
  As a KMS consumer
  I want bounded authenticated encryption and all-or-nothing decryption behind opaque key handles
  So that encryption behavior remains provider-neutral while restricted-local nonce reuse and decryption-oracle risks fail closed

  Rules:
  - AES_256 identifies 32-byte secret key material; AES_256_GCM is a separate per-operation scheme
  - ENCRYPT and DECRYPT are separate intrinsic usages and configured-policy operations; no ENCRYPT_DECRYPT usage or operation exists
  - Admission order is authorization, lifecycle eligibility, intrinsic operation usage, configured operation policy, and provider invocation; every denial stops all later gates
  - Version 1 accepts plaintext from 0 through 1,048,576 bytes, a canonical strict UTF-8 KeyHandle of at most 255 bytes, and no caller-supplied AAD
  - Every version 1 envelope is at most 1,048,877 bytes and uses exact network-byte-order MAGRAEAD framing with a 96-bit nonce and detached 128-bit authentication tag
  - Canonical internal AAD is the exact encoded magic, format version, scheme ID, flags, key-handle length, opaque key-handle bytes, and ciphertext length; the handle is never normalized, folded, aliased, decoded and re-encoded, or substituted
  - Parsing validates each declared length and the checked exact total before slicing, copying, allocating, converting, adding, or invoking a provider; truncation, trailing bytes, unsupported values, non-canonical handles, and every bound violation are rejected
  - After normal admission gates, every attacker-controlled framing, binding, or authentication failure is the single provider-neutral outcome DECRYPTION_FAILED and releases no plaintext or detailed diagnostic
  - No plaintext crosses the provider/application release boundary until final GCM authentication of the complete input succeeds
  - Each nonce is the key's generated fixedField[64 bits] followed by an unsigned network-byte-order counter[32 bits], starting at zero and allowing exactly 2^32 hard reservations
  - The allocator forces a complete versioned checksummed high-water transition before provider entry while holding both an in-process JVM mutex and an exclusive cooperating-process journal lock
  - Committed reservations are burned after every later failure or crash; exhaustion is permanent, and torn, corrupt, unsupported, impossible, gapped, or ambiguous allocator state fails closed without truncation, reset, guessing, or counter reuse
  - Successful ENCRYPT releases an envelope only after durable KEY_USED_FOR_ENCRYPT; successful DECRYPT releases plaintext only after durable KEY_USED_FOR_DECRYPT
  - Version 1 provides no caller AAD, exact-result replay, encryption or decryption idempotency, or valid-envelope anti-replay
  - These requirements make no distributed-allocation, active-state cloning, hostile-rollback, backup, restore, HSM, external immutable or WORM audit, production-assurance, regulatory, or compliance claim

  @functional-requirement @non-functional-requirement @not-implemented @adr-0013 @REQ-KMS-ENCRYPTION-001
  Scenario Outline: Encrypt bounded plaintext into the exact MAGRAEAD version 1 envelope
    Given caller "data-service" is authorized to use an ENABLED AES_256 key with intrinsic usage ENCRYPT
    And configured ENCRYPT policy allows the operation under the ADR 0012 admission protocol
    And the opaque KeyHandle has canonical strict UTF-8 bytes no longer than 255 bytes
    And the caller supplies no additional authenticated data
    And the caller supplies "<plaintext-description>" containing exactly <plaintext-length> bytes
    When KMS encrypts with provider-neutral scheme AES_256_GCM
    Then the provider uses a KMS-allocated nonce of exactly 12 bytes and a GCM authentication tag of exactly 16 bytes
    And the returned envelope contains these fields in exact order:
      | field                 | width or value                                                       |
      | magic                 | 8 bytes containing ASCII MAGRAEAD                                    |
      | formatVersion         | unsigned 8-bit value 1                                                |
      | schemeId              | unsigned 8-bit stable value 1 for AES_256_GCM, never a Java ordinal  |
      | flags                 | unsigned 16-bit network-byte-order value 0                            |
      | keyHandleLength       | unsigned 16-bit network-byte-order exact UTF-8 byte length            |
      | keyHandle             | exact opaque canonical KeyHandle UTF-8 bytes                          |
      | nonce                 | exactly 12 bytes                                                      |
      | ciphertextLength      | unsigned 32-bit network-byte-order value <plaintext-length>           |
      | ciphertext            | exactly <plaintext-length> bytes                                      |
      | tag                   | exactly 16 detached bytes                                             |
    And ciphertextLength excludes the tag and equals the plaintext length for this no-padding GCM profile
    And the complete envelope is no larger than 1,048,877 bytes
    And the exact internal AAD is magic || formatVersion || schemeId || flags || keyHandleLength || exact keyHandle bytes || ciphertextLength using the envelope widths and network byte order
    And neither the nonce nor any caller AAD is appended to that canonical internal AAD
    And no secret key byte is returned
    And a plaintext input of 1,048,577 bytes is rejected before nonce reservation, terminal audit, or provider invocation

    Examples:
      | plaintext-description     | plaintext-length |
      | empty plaintext           | 0                |
      | UTF-8 bytes hello-world   | 11               |
      | maximum admitted input    | 1048576          |

  @functional-requirement @non-functional-requirement @not-implemented @adr-0013 @REQ-KMS-ENCRYPTION-002
  Scenario: Authenticate a complete valid envelope before releasing any plaintext
    Given caller "data-service" is authorized to use an ENABLED AES_256 key with intrinsic usage DECRYPT
    And configured DECRYPT policy allows the operation under the ADR 0012 admission protocol
    And a strictly valid MAGRAEAD version 1 envelope binds that key's exact opaque KeyHandle and the UTF-8 plaintext bytes of "hello-world"
    And the selected provider may produce provisional plaintext during authenticated decryption
    When KMS decrypts the complete envelope with provider-neutral scheme AES_256_GCM
    Then the envelope is strictly parsed and its canonical internal AAD is supplied exactly as encoded
    And no provisional plaintext crosses the provider/application release boundary
    And final GCM tag verification authenticates the complete ciphertext and tag before output becomes releasable
    And KMS returns exactly the original plaintext bytes of "hello-world" with no partial or additional output

  @functional-requirement @non-functional-requirement @not-implemented @adr-0013 @REQ-KMS-ENCRYPTION-003
  Scenario Outline: Stop at a missing intrinsic AES usage before configured policy or provider entry
    Given authorization allows an AES_256_GCM "<operation>" request
    And the AES_256 key is ENABLED with intrinsic usages "<intrinsic-usages>"
    And configured policy would contain an ALLOW rule for "<operation>"
    When KMS evaluates the request in the required admission order
    Then the result is exactly KEY_USAGE_DENIED
    And evaluation stops at intrinsic "<operation>" usage
    And the configured-policy snapshot is not read
    And no POLICY_DENIED_OPERATION is produced
    And no nonce is reserved and the AES provider is not invoked

    Examples:
      | operation | intrinsic-usages |
      | ENCRYPT   | DECRYPT          |
      | DECRYPT   | ENCRYPT          |

  @functional-requirement @non-functional-requirement @not-implemented @adr-0013 @REQ-KMS-ENCRYPTION-004
  Scenario Outline: Collapse post-admission framing and authentication failures to one decryption outcome
    Given authorization, ENABLED lifecycle, intrinsic DECRYPT usage, and configured DECRYPT policy allow the requested AES_256 key
    And the submitted input has "<failure-condition>"
    When KMS attempts to parse and authenticate the submitted MAGRAEAD input
    Then the only caller-visible result is exactly DECRYPTION_FAILED
    And no plaintext byte is released, including provisional provider output
    And the response reveals no failure category, field name, wrong-key indication, provider exception, mechanism, native code, or diagnostic
    And every attacker-controlled declared length and checked total is validated before slicing, copying, allocating, integer conversion, integer addition, or provider input
    And no attacker-controlled length drives an unchecked allocation or provider invocation
    And malformed framing is rejected before provider entry while equivalent provider authentication failures retain the same caller-visible outcome

    Examples:
      | failure-condition                                                                                         |
      | an otherwise valid envelope authenticated under a different AES-256 key while carrying the requested handle |
      | one altered byte in the ASCII MAGRAEAD magic header                                                       |
      | an unsupported formatVersion                                                                             |
      | an unsupported schemeId                                                                                  |
      | nonzero or unknown flags                                                                                 |
      | an embedded KeyHandle different from the requested exact opaque KeyHandle                                |
      | malformed UTF-8 or a non-canonical KeyHandle encoding                                                    |
      | a keyHandleLength greater than 255 bytes                                                                 |
      | one altered nonce byte                                                                                   |
      | one altered ciphertext byte                                                                              |
      | one altered authentication-tag byte                                                                      |
      | truncation within any fixed field, handle, ciphertext, or tag                                            |
      | bytes trailing after the exact total implied by the fields                                               |
      | ciphertextLength greater than 1,048,576                                                                 |
      | a total envelope length greater than 1,048,877                                                           |
      | a declared ciphertextLength inconsistent with the exact remaining ciphertext and tag bytes              |
      | a declared length whose checked conversion or checked total cannot be represented safely                 |
      | an AEADBadTagException or equivalent provider authentication failure                                     |

  @functional-requirement @non-functional-requirement @not-implemented @adr-0013 @REQ-KMS-ENCRYPTION-005
  Scenario Outline: Reserve nonce high-water durably before provider entry and recover without reuse
    Given an AES_256 key has one durably stored generated 64-bit fixedField and allocator state "<allocator-state>"
    And authorization, lifecycle, intrinsic ENCRYPT usage, and configured ENCRYPT policy allow every described request
    When encryption reaches the allocator under both the in-process JVM mutex and exclusive cooperating-process nonce-journal lock
    Then <operation-outcome>
    And the AES provider is invoked <provider-calls> time(s)
    And <durable-or-recovery-effect>
    And <preservation-effect>
    And no failed or recovered path wraps, resets, guesses, scans past invalid state, or reuses a selected counter

    Examples:
      | allocator-state                                                                                           | operation-outcome                                                                                   | provider-calls | durable-or-recovery-effect                                                                                                           | preservation-effect                                                                                         |
      | nextCounter 0 and a complete checksummed transition from 0 to 1 receives force acknowledgement           | counter 0 is encoded unsigned big-endian after the fixedField and provider entry occurs only afterward | 1              | high-water 1 is durable before provider entry                                                                                        | the complete transition remains unchanged                                                                  |
      | nextCounter 0 with two concurrent threads in one JVM                                                      | the JVM mutex serializes reservations and returns distinct counters 0 and 1                         | 2              | complete transitions to high-water 1 and then 2 are each forced before their provider entry                                         | both complete transitions remain ordered                                                                   |
      | nextCounter 0 with two cooperating local processes                                                       | the exclusive process lock serializes reservations and returns distinct counters 0 and 1            | 2              | complete transitions to high-water 1 and then 2 are each forced before their provider entry                                         | both complete transitions remain ordered                                                                   |
      | high-water 1 after counter 0 committed and a later provider failure or crash                              | the next admitted request selects counter 1 rather than counter 0                                   | 1              | recovery resumes at high-water 1 and forces advancement to 2 before provider entry                                                   | counter 0 remains burned                                                                                    |
      | a complete valid transition from 0 to 1 was written but its force acknowledgement failed                 | the failing invocation returns a nonce-allocation failure and never permits provider entry           | 0              | reopening validates the surviving complete transition, advances recovered high-water to 1, and burns counter 0                       | the complete valid transition is preserved and re-forced unchanged rather than rewritten                   |
      | a physically torn tail for a transition from 0 to 1 after force acknowledgement failed                  | the failing invocation and every reopen keep the allocator unavailable                              | 0              | the torn transition does not advance high-water and allocator recovery remains fail closed                                           | the physical torn tail is preserved without truncation, replacement, safe continuation, or counter reuse   |
      | a complete transition with an invalid checksum                                                           | allocator recovery fails closed before selecting a counter                                           | 0              | no high-water advancement or encryption is admitted                                                                                  | the invalid record is preserved without rewriting or scanning past it                                      |
      | a complete transition with an unsupported allocator-record version                                       | allocator recovery fails closed before selecting a counter                                           | 0              | no high-water advancement or encryption is admitted                                                                                  | the unsupported record is preserved without reinterpretation                                               |
      | a complete transition from 4 directly to 6                                                               | allocator recovery fails closed because the transition is impossible                                 | 0              | no high-water advancement or encryption is admitted                                                                                  | the impossible transition is preserved without repair                                                      |
      | a committed high-water 1 followed by a transition from 2 to 3                                            | allocator recovery fails closed because the journal contains a gap                                   | 0              | no high-water advancement or encryption is admitted                                                                                  | the gapped journal is preserved without guessing a missing reservation                                     |
      | complete conflicting records make the highest committed high-water ambiguous                             | allocator recovery fails closed before selecting a counter                                           | 0              | no candidate high-water is chosen and no encryption is admitted                                                                      | the ambiguous state is preserved without choosing, deleting, or replacing evidence                         |
      | counter 7 was forced to high-water 8 before a later encryption-provider failure                          | the encryption fails without making counter 7 available again                                        | 1              | restart resumes at high-water 8 and every later request selects a greater counter                                                     | the committed reservation remains burned                                                                   |

  @functional-requirement @non-functional-requirement @not-implemented @adr-0013 @REQ-KMS-ENCRYPTION-006
  Scenario: Make nonce exhaustion permanent for encryption without disabling decryption
    Given an ENABLED AES_256 key has completed exactly 2^32 hard nonce reservations
    And its durable allocator state has nextCounter equal to 2^32
    And authorization, intrinsic usage, and configured policy would otherwise allow both ENCRYPT and DECRYPT
    When a caller requests another ENCRYPT operation
    Then KMS returns exactly ENCRYPTION_NONCE_EXHAUSTED without reserving, wrapping, or resetting a counter
    And the encryption provider is not invoked
    And the key is not implicitly disabled, destroyed, copied, or assigned another fixedField
    When the caller submits a historically valid MAGRAEAD envelope for DECRYPT
    Then exhaustion does not block that DECRYPT operation while lifecycle and policy remain eligible

  @functional-requirement @non-functional-requirement @not-implemented @adr-0013 @REQ-KMS-ENCRYPTION-007
  Scenario Outline: Withhold AES operation output until terminal key-use audit is durable
    Given authorization, lifecycle, intrinsic usage, configured policy, nonce allocation when applicable, and provider processing permit "<case>"
    When KMS applies the terminal audit release boundary
    Then <caller-outcome>
    And <audit-outcome>
    And <retry-or-replay-outcome>
    And each terminal key-use event contains only caller identity, exact opaque KeyHandle, provider-neutral operation and scheme, timestamp, and stable outcome
    And no terminal key-use event contains plaintext, ciphertext, envelope, nonce, tag, secret key, provider detail, exception, credential, or transport identifier
    And PolicyEvaluationId remains only configured-policy evaluation and denial identity

    Examples:
      | case                                                    | caller-outcome                                                                 | audit-outcome                                                                                           | retry-or-replay-outcome                                                                                       |
      | a successful ENCRYPT provider result                    | the MAGRAEAD envelope is released only after the terminal boundary succeeds   | durable KEY_USED_FOR_ENCRYPT precedes envelope release                                                   | the consumed nonce reservation remains committed                                                             |
      | a successful DECRYPT with final authentication          | the complete plaintext is released only after the terminal boundary succeeds  | durable KEY_USED_FOR_DECRYPT precedes plaintext release                                                  | the valid envelope is not marked as consumed                                                                  |
      | KEY_USED_FOR_ENCRYPT cannot be durably committed        | a stable operational audit failure is returned and the envelope is withheld   | no encryption success is reported without the required durable terminal event                            | the already reserved nonce remains burned                                                                     |
      | KEY_USED_FOR_DECRYPT cannot be durably committed        | a stable operational audit failure is returned and all plaintext is withheld  | no decryption success is reported without the required durable terminal event                            | retry requires fresh authorization, lifecycle, intrinsic usage, configured policy, provider, and audit work  |
      | ENCRYPT is retried after response loss                  | the retry is a new operation and may return a different valid envelope         | a new successful operation requires its own terminal KEY_USED_FOR_ENCRYPT commitment                     | the retry consumes a new durable nonce reservation and receives no exact-result replay or idempotency         |
      | DECRYPT is retried with the same valid envelope         | the retry is a fresh admission that may return the same authenticated plaintext | a new successful operation requires its own terminal KEY_USED_FOR_DECRYPT commitment                   | no exact-result replay or operation idempotency is implied                                                    |
      | the same valid envelope is submitted again after success | the request is freshly admitted and may decrypt successfully again             | every successful decryption independently requires terminal KEY_USED_FOR_DECRYPT before plaintext release | successful GCM authentication provides no KMS-level valid-envelope anti-replay                               |
