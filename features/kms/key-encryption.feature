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
  - Version 1 accepts plaintext from 0 through 1,048,576 bytes, a strict byte-preserving UTF-8 KeyHandle from 1 through 255 bytes, and no caller-supplied AAD; this establishes a global non-empty KeyHandle invariant of 1 through 255 UTF-8 bytes
  - Every version 1 envelope is at most 1,048,877 bytes and uses exact network-byte-order MAGRAEAD framing with a 96-bit nonce and detached 128-bit authentication tag
  - A canonical handle decodes with strict malformed and unmappable UTF-8 rejection and re-encodes to exactly the original bytes; canonical internal AAD uses those original bytes without Unicode normalization, case folding, trimming, alias resolution, substitution, or replacement
  - Parsing validates each declared length and the checked exact total before slicing, copying, allocating, converting, adding, or invoking a provider; truncation, trailing bytes, unsupported values, non-canonical handles, and every bound violation are rejected
  - After normal admission gates, every attacker-controlled framing, binding, or authentication failure is the single provider-neutral outcome DECRYPTION_FAILED and releases no plaintext or detailed diagnostic
  - No plaintext crosses the provider/application release boundary until final GCM authentication of the complete input succeeds
  - Each nonce is the key's generated fixedField[64 bits] followed by an unsigned network-byte-order counter[32 bits], starting at zero and allowing exactly 2^32 hard reservations
  - Planned Nonce Authority v1 uses one bounded immutable per-key authority; its checksum-bound OPEN/CLOSED filename state advances only by a non-replacing atomic same-directory rename of the exact observed source to an absent successor with a fresh UUIDv4 used solely as an internal transition token, followed by acknowledged containing-directory fsync before provider entry; recovery is bounded O(1) over one authority, under exactly one active KMS process on one host and one qualified owner-only host-local POSIX filesystem
  - Every acknowledged or recovery-visible successor burns its selected reservation despite every later failure or crash; exhaustion is permanent, and absent, multiple, malformed, corrupt, unsupported, impossible, or ambiguous allocator state fails closed without truncation, reset, guessing, or counter reuse; no per-reservation history is stored, and Nonce Authority v1 makes no migration, shared-filesystem, multi-process KMS, multi-node, rollback, or hostile-writer claim
  - Successful ENCRYPT releases an envelope only after durable KEY_USED_FOR_ENCRYPT; successful DECRYPT releases plaintext only after durable KEY_USED_FOR_DECRYPT
  - Version 1 provides no caller AAD, exact-result replay, encryption or decryption idempotency, or valid-envelope anti-replay
  - These requirements make no distributed-allocation, active-state cloning, hostile-rollback, backup, restore, HSM, external immutable or WORM audit, production-assurance, regulatory, or compliance claim

  @functional-requirement @non-functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-001
  Scenario Outline: Encrypt bounded plaintext into the exact MAGRAEAD version 1 envelope
    Given caller "data-service" is authorized to use an ENABLED AES_256 key with intrinsic usage ENCRYPT
    And configured ENCRYPT policy allows the operation under the ADR 0012 admission protocol
    And the opaque KeyHandle has from 1 through 255 strict UTF-8 bytes whose strict decode and UTF-8 re-encode equal the original bytes exactly
    And the KeyHandle bytes undergo no Unicode normalization, case folding, trimming, alias resolution, substitution, or replacement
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

  @functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-001
  Scenario: Preserve exact multi-byte KeyHandle bytes in MAGRAEAD version 1
    Given a MAGRAEAD version 1 envelope uses Unicode KeyHandle "tést-key-🔑"
    When infrastructure encodes the MAGRAEAD envelope
    Then the envelope keyHandle field contains the exact original strict UTF-8 bytes
    And parsing the envelope preserves its exact KeyHandle and cryptographic fields

  @functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-001
  Scenario: Reject malformed UTF-16 at MAGRAEAD KeyHandle text encoding
    Given the MAGRAEAD KeyHandle text contains an unpaired high surrogate
    When infrastructure encodes MAGRAEAD KeyHandle text directly
    Then malformed UTF-16 is rejected before envelope bytes or AAD are produced

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0013 @REQ-KMS-ENCRYPTION-002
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

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0013 @REQ-KMS-ENCRYPTION-003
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

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0013 @REQ-KMS-ENCRYPTION-004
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

  @functional-requirement @non-functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-005
  Scenario Outline: Advance one bounded Nonce Authority v1 rename authority before provider entry and recover without reuse
    Given a canonical KeyHandle has 1 through 255 strict UTF-8 bytes whose strict decode and re-encode equal the original bytes without normalization
    # Exact directory grammar: nonce-authority-<D>.v1/
    And its sole per-key directory basename is exact ASCII "nonce-authority-" followed by D and ".v1", where D is the 64 lowercase hexadecimal SHA-256 digest of ASCII "NONCE-AUTHORITY-DIR-V1" followed by the unsigned-u16 network-byte-order KeyHandle length and the exact KeyHandle bytes, directly below the selected normalized Nonce Authority root
    And the configured root and per-key directory are real owner-only POSIX directories with exact mode 0700, no access-granting ACL, and no symbolic-link path component
    And after completed initialization the directory has exactly one non-dot authority entry unless the matrix precondition explicitly describes initialization, absence, collision, or invalid inventory
    # Exact anchored, case-sensitive authority filename regex from ADR 0013
    And every recognized authority basename matches exactly "\Anonce-authority-v1-(OPEN|CLOSED)-([0-9]{10})-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})-([0-9a-f]{64})\.authority\z"
    And decimalCounter is exactly ten zero-padded ASCII decimal digits for nextCounter 0000000000 through 4294967296, the UUID is canonical lowercase UUIDv4 text, and stateChecksum is exactly 64 lowercase hexadecimal SHA-256 digits
    And every successful transition uses a fresh UUIDv4 whose version bits are 0100 and RFC 4122 variant bits are 10
    And OPEN permits nextCounter n only from 0 through 4294967295, with reservation successor OPEN(n + 1) except final successor CLOSED(4294967296), lifecycle closure has only successor CLOSED(n) without consuming n, and CLOSED permits nextCounter only from 0 through 4294967296 and has no successor
    And the immutable authority file has exactly these unsigned network-byte-order fields in order:
      | field                  | width or exact value                                              |
      | magic                  | 8 bytes containing ASCII NONCAUTH                                 |
      | formatVersion          | unsigned 16-bit value 1                                            |
      | authorityLength        | unsigned 16-bit value 59 + keyHandleLength                        |
      | flags                  | unsigned 32-bit value 0                                            |
      | checksumAlgorithmId    | unsigned 8-bit value 1 for SHA-256                                 |
      | keyHandleLength        | unsigned 16-bit value from 1 through 255                           |
      | fixedField             | exact 8 bytes matching live schema-3 custody                       |
      | keyHandle              | exact strict UTF-8 bytes matching live schema-3 custody            |
      | authorityChecksum      | exactly 32 bytes                                                   |
    And authorityChecksum equals SHA-256 of ASCII "NONCE-AUTHORITY-V1" followed by every authority byte from magic through the final KeyHandle byte exactly as stored
    And stateChecksum equals lowercase hexadecimal SHA-256 of ASCII "NONCE-AUTHORITY-STATE-NAME-V1" followed by authorityChecksum, state byte 0x00 for OPEN or 0x01 for CLOSED, unsigned-u64 network-byte-order nextCounter, and the 16 decoded UUID bytes, exactly in that order
    And the complete authority is exactly 60 through 314 bytes, an owner-only non-symbolic-link regular file with exact mode 0600, link count one, no access-granting ACL, and stable identity across no-follow open and validation
    And the authority bytes are written and forced once during initialization and never mutate during reservation, closure, or recovery
    And the checksum-valid authority binds the exact canonical KeyHandle, generated 8-byte fixedField, and initialNextCounter 0 from live schema-3 custody
    And initialization creates the owner-only per-key directory and fsyncs the configured root, then writes and forces the initial OPEN(0000000000) authority and fsyncs its directory before durable KEY_CREATED, ENABLED, or key-publication response
    And every reservation follows authorization, lifecycle, intrinsic ENCRYPT usage, and configured ENCRYPT policy and then revalidates containment, custody, lifecycle, directory identity, sole entry, canonical filename, immutable bytes, ownership, permissions, links, ACL, and filesystem qualification
    And exactly one active KMS process on one host owns allocation, lifecycle closure, startup, and recovery for this authority
    And the selected operating system, Java or native boundary, mount, and host-local storage stack are explicitly qualified for non-replacing atomic same-directory rename of the exact observed source and crash persistence after containing-directory fsync
    And the matrix case is "<case>" with precondition "<precondition>"
    When KMS performs "<action>"
    Then <caller-outcome>
    And the AES encryption provider is invoked <provider-calls>
    And <authority-outcome>
    And <release-outcome>
    And a reservation from OPEN(n) renames that same observed source to the absent OPEN(n + 1) successor, or from final OPEN(4294967295) to CLOSED(4294967296), before constructing fixedField followed by unsigned big-endian u32 n
    And only a positively classified missing observed source is stale-retried after discarding n and fully revalidating the one current bounded authority; UUID collision, target collision, or any other rename result fails closed
    And every successful rename is followed by acknowledged fsync of that same containing per-key directory before provider entry, output, lifecycle completion, or reuse
    And an uncertain rename or fsync acknowledgement withholds provider entry and output until bounded recovery finds only the checksum-valid old source or only its checksum-valid successor and acknowledges containing-directory fsync
    And startup and recovery inspect one canonical filename and one immutable authority of at most 314 bytes in constant work independent of nextCounter and never read reservation history
    And every non-exhaustion initialization, path, inventory, ownership, permission, ACL, link, type, containment, device, I/O, rename, fsync, parse, UTF-8, range, state, binding, checksum, ambiguity, unsupported-format, lifecycle-closed, or integrity failure at the encryption allocator boundary returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE
    And only fully valid CLOSED(4294967296) returns exactly ENCRYPTION_NONCE_EXHAUSTED for ENCRYPT, without reset, wrap, reopening, provider entry, or effect on otherwise eligible historical DECRYPT
    And disablement and destruction close admission by exact-source OPEN(n) to CLOSED(n) rename without consuming n, fsync the directory, drain earlier admitted operations, and never recover CLOSED back to OPEN
    And the unsupported legacy no-migration input is the former append-journal regular file named exact ASCII "nonce-" followed by lowercase hexadecimal SHA-256 of the raw exact KeyHandle bytes and ".v1"; it and every growing, legacy, alternate, imported, or partially recognized Nonce Authority representation are rejected without migration, replay, repair, fallback, or reinterpretation, and every former branded MAGNONCE namespace representation is rejected as unsupported pre-release input under the same no-compatibility, no-migration rule
    And the strict owner-only boundary rejects symlinks, hard links, extra entries, aliases, identity changes, unqualified local filesystems, shared or remote filesystems, unsupported rename semantics, and unsupported directory-fsync semantics
    And UUIDv4 has no nonce, key, lifecycle, authorization, policy, operation, idempotency, audit, uniqueness-evidence, or replay meaning, and no reservation history is stored
    And Nonce Authority v1 claims no migration, multi-process, multi-node, cross-host, NFS, shared-filesystem, active-standby, failover, distributed-allocation, hostile-writer, privileged-mutation, rollback, snapshot, clone, backup, restore, exact-result-replay, response-loss-replay, valid-envelope-anti-replay, HSM, FIPS, assurance, or compliance guarantee

    Examples:
      | case | precondition | action | caller-outcome | provider-calls | authority-outcome | release-outcome |
      | 01 initialization after schema-3 custody | schema-3 AES custody is durable with the exact handle, fixedField, and initialNextCounter 0 and no allocator path exists | publish the new AES key | no key-publication response is released until allocator initialization, KEY_CREATED, and ENABLED are durable in that order | zero times | exactly one forced immutable authority is published at canonical OPEN(0000000000) with a fresh UUIDv4 and valid stateChecksum and both required directory fsyncs are acknowledged | KEY_CREATED and ENABLED occur only after allocator durability |
      | 02 initialization failure | authority write, authority force, root fsync, per-key-directory fsync, existing state, or path validation fails during publication | initialize Nonce Authority v1 for the new AES key | no key-publication response is released and initialization fails closed | zero times | no incomplete or uncertain state is treated as OPEN(0000000000) and existing evidence is not replaced | KEY_CREATED and ENABLED are not durably committed for the failed publication |
      | 03 enabled key without authority | an ENABLED AES key has valid live schema-3 custody but its canonical per-key directory has zero authority entries | request ENCRYPT | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | no authority, counter, or UUID is synthesized and no rename occurs | no envelope is released |
      | 04 reserve counter zero | the sole authority is checksum-valid OPEN(0000000000) | reserve the first nonce | allocation succeeds with nonce fixedField followed by 00000000 | exactly one time after directory fsync | the exact observed source is renamed to fresh-token OPEN(0000000001) and the directory fsync is acknowledged | counter 0 is burned before provider entry |
      | 05 unsigned big-endian counter | the sole authority is checksum-valid OPEN(0016909060), representing decimal nextCounter 16909060 | reserve that nonce | allocation succeeds with nonce fixedField followed by bytes 01 02 03 04 | exactly one time after directory fsync | the exact observed source becomes fresh-token OPEN(0016909061), representing decimal nextCounter 16909061 | selected counter 16909060 is burned before provider entry |
      | 06 two-thread stale retry | two admitted threads in the one active process observe the same OPEN(0000000000) source | both threads reserve concurrently | both allocations succeed with distinct counters 0 and 1 after the loser discards stale counter 0 and reloads | exactly two times, once for each directory-fsynced reservation | one exact-source rename reaches OPEN(0000000001) and the stale-source retry reaches OPEN(0000000002) with fresh UUIDs | neither thread supplies duplicate nonce bytes |
      | 07 bounded many-thread contention | M admitted threads in the one active process contend from one valid OPEN counter n authority | all M threads reserve | all successful allocations receive the contiguous distinct counters n through n + M - 1 with stale retries bounded to current-state reloads | exactly M times, once per acknowledged successor fsync | the sole authority ends at the valid successor counter n + M without any history file or scan | no selected counter is reused or returned to more than one provider call |
      | 08 source-missing retry | one contender loses only because its exact observed checksum-valid OPEN source is missing after another valid transition | the losing contender retries | the stale attempt exposes no provider call and the retry reserves only from the fully revalidated current OPEN counter | exactly one time for the retry after its own directory fsync | the stale candidate UUID and counter are discarded and one fresh valid successor becomes sole | no nonce from the missing source attempt is constructed or released |
      | 09 UUID collision | the fresh-token source supplies a UUID already used by the observed source or otherwise fails the required freshness check | attempt a reservation or closure | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | no rename occurs and the checksum-valid observed authority remains sole | no counter, envelope, disablement, or destruction completion is released |
      | 10 target collision | the absent-successor precondition is lost because the computed target pathname exists or rename reports destination collision | attempt exact-source rename | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE without classifying the collision as stale source | zero times | no candidate state is selected, deleted, replaced, or repaired | no counter or output is released |
      | 11 error before rename | validation, fresh UUID production, checksum calculation, or another operation fails before exact-source rename | attempt a reservation | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | the observed OPEN authority remains unchanged and its counter remains available after full recovery | no nonce or envelope is released |
      | 12 visible rename with fsync failure | exact-source rename to a valid successor is visible but containing-directory fsync fails or is uncertain | complete the failing reservation invocation | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | the allocator becomes unavailable until recovery validates the sole successor and acknowledges directory fsync, after which its selected counter remains burned | the failed invocation releases no nonce or envelope |
      | 13 restart finds old or target | restart independently presents either the sole checksum-valid old source or the sole checksum-valid expected successor after an uncertain transition | recover each bounded fixture | recovery accepts only the sole old fixture as not advanced and only the sole successor fixture as advanced after directory fsync | zero times | old preserves its counter for a later reservation while successor preserves its incremented counter as authoritative | recovery releases no envelope and never guesses between states |
      | 14 reservation after recovered successor | recovery has accepted and fsynced the sole valid successor OPEN counter n + 1 after an uncertain prior transition | reserve a later nonce | allocation selects counter n + 1 rather than n | exactly one time after the later successor fsync | a fresh exact-source rename advances the sole authority to counter n + 2 | prior counter n remains burned |
      | 15 provider failure burns reservation | OPEN counter 7 is renamed to OPEN counter 8 and directory fsync succeeds before the provider fails | perform ENCRYPT | the encryption operation fails without making counter 7 available again | exactly one time | restart recovers OPEN counter 8 and every later reservation selects 8 or greater | no failed-provider path rolls authority back or releases an envelope |
      | 16 terminal-audit failure burns reservation | a reservation for counter 8 is renamed and directory-fsynced and provider processing succeeds but KEY_USED_FOR_ENCRYPT cannot be durably committed | apply the terminal audit boundary | KMS returns exactly ENCRYPTION_AUDIT_COMMIT_FAILURE | exactly one time | the successor counter 9 remains authoritative across restart | the envelope is withheld and counter 8 remains burned |
      | 17 response-loss retry is fresh | one ENCRYPT durably reserves counter 9 and completes terminal audit but its response is lost | retry the same logical encryption request | the retry is freshly admitted and may return a different valid envelope | exactly one additional time after a fresh reservation fsync | the retry advances from counter 10 to 11 with a fresh UUID rather than replaying counter 9 or its result | no exact-result or response-loss replay is provided |
      | 18 last counter reaches terminal | the sole authority is checksum-valid OPEN(4294967295) | reserve the final available nonce | allocation succeeds with fixedField followed by ff ff ff ff | exactly one time after directory fsync | the exact observed source becomes fresh-token CLOSED(4294967296) | counter 2^32 - 1 is burned and every later ENCRYPT is exhausted |
      | 19 constant-work terminal recovery | restart sees exactly one checksum-valid immutable authority named by valid CLOSED(4294967296) | recover and request ENCRYPT | KMS returns exactly ENCRYPTION_NONCE_EXHAUSTED | zero times | recovery reads one filename and at most 314 immutable bytes, fsyncs the directory, and performs no counter-proportional work | no history scan, wrap, reset, or provider entry occurs |
      | 20 decryption unaffected by exhaustion | the key remains lifecycle-eligible for DECRYPT and its allocator is valid CLOSED counter 2^32 | submit a historically valid MAGRAEAD envelope | allocator exhaustion does not change the independently admitted DECRYPT result | zero encryption-provider times | the CLOSED authority remains unchanged | eligible authenticated decryption remains possible and no allocator reopen occurs |
      | 21 wrong directory digest | a valid authority is placed under a basename of ASCII "nonce-authority-" followed by D and ".v1" where D is not SHA-256 of ASCII "NONCE-AUTHORITY-DIR-V1" followed by the unsigned-u16 network-byte-order exact custody KeyHandle length and exact custody KeyHandle bytes | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | the substituted directory and authority are preserved without use | no counter, output, disablement, or destruction completion is released |
      | 22 filename checksum or canonical-form failure | the sole entry has a wrong stateChecksum or a noncanonical state token, ten-digit decimalCounter, lowercase UUIDv4 text, lowercase checksum rendering, field order, separator, .authority suffix, or trailing character | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | the entry is preserved without normalization, alternate parsing, rename, or state selection | no counter or output is released |
      | 23 invalid state, counter, or successor | OPEN names 4294967296, CLOSED exceeds 4294967296, a reservation does not advance OPEN(n) to OPEN(n + 1) or final OPEN(4294967295) to CLOSED(4294967296), lifecycle closure does not preserve n from OPEN(n) to CLOSED(n), or CLOSED has a successor | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | no candidate state, counter, or successor is selected or repaired | no counter or output is released |
      | 24 invalid authority header, UTF-8, or checksum | immutable bytes have wrong magic, version, computed length, flags, algorithm ID, handle length, strict UTF-8 canonicality, exact file length, or authorityChecksum | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | the invalid immutable file is preserved without scanning past, rewriting, or reinterpretation | no counter or output is released |
      | 25 custody binding mismatch | the authority KeyHandle or fixedField differs from live schema-3 custody, custody initialNextCounter is not 0, or custody is not live RAW_AES_256 | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | neither filename checksum nor otherwise valid authority bytes override custody | no counter or output is released |
      | 26 missing authority | the canonical per-key directory exists with zero non-dot entries after initialization | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | OPEN counter 0 is never inferred, recreated, imported, or reset | no counter or output is released |
      | 27 ambiguous, multiple, additional, or malformed entries | the directory contains old and target, two recognized authorities, one authority plus any extra entry, or any malformed entry | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | no candidate is selected and no evidence is deleted, replaced, quarantined, or repaired | no counter or output is released |
      | 28 unsafe path or metadata | root, directory, or authority uses a symlink, authority has link count other than one, an entry is not a regular file, ownership differs, an ACL grants another account access, mode differs from 0700 or 0600, containment fails, or identity changes | start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | no unsafe path or entry is followed, trusted, renamed, or modified | no counter or output is released |
      | 29 unqualified storage semantics | storage is a different device, network or shared filesystem, remotely cached path, unqualified mount, or lacks qualified no-replace exact-source rename or containing-directory-fsync crash semantics | initialize, start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | the device or filesystem is never promoted from POSIX naming alone and no transition is trusted | no counter, output, key-publication response, disablement, or destruction completion is released |
      | 30 disable closes then drains | disablement closes new admission while an earlier admitted reservation competes from the same valid OPEN counter n source | disable the AES key | disablement completes only after the winner is resolved, a sole valid CLOSED state is directory-fsynced, and all earlier admitted work terminates | at most once for the earlier admitted operation and never for later admission | if reservation wins its n is burned before closure retries from the successor; if closure wins counter n is not consumed | no operation admitted after closure attempts reservation and the key becomes DISABLED only after drain |
      | 31 destruction closes before custody destruction | destruction begins from a valid OPEN authority while new admission is closed | destroy the AES key | destruction does not pass the ADR 0010 drain or destroy custody before a valid CLOSED authority and acknowledged directory fsync | only for operations admitted before the closure boundary | exact-source closure consumes no counter and remains CLOSED through the drain | custody destruction and DESTROYED occur only after allocator closure and drain complete |
      | 32 restart completes uncertain closure | restart finds either sole valid OPEN counter n or sole valid CLOSED counter n after closure acknowledgement was uncertain and admission remains closed | recover lifecycle closure | sole OPEN is retried to a fresh CLOSED successor and sole CLOSED is accepted only after directory fsync | zero times | recovery never reopens admission and ends with one checksum-valid CLOSED authority | disablement or destruction may resume only after closure durability is acknowledged |
      | 33 ENABLED key with lifecycle CLOSED authority | metadata still says ENABLED but the sole valid authority is CLOSED below counter 2^32 because lifecycle closure already won | request ENCRYPT | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE rather than exhaustion | zero times | CLOSED remains unchanged and has no successor | no nonce or envelope is released |
      | 34 CLOSED recovery is idempotent | startup or repeated recovery sees the same sole checksum-valid CLOSED authority and directory fsync succeeds | recover repeatedly | recovery returns the same closed or exhausted classification without mutation | zero times | filename, UUID, stateChecksum, immutable bytes, state, and decimalCounter remain byte-for-byte unchanged | CLOSED never transitions to OPEN and no counter is consumed |
      | 35 old append state has no migration | the unsupported legacy regular-file path named ASCII "nonce-" followed by the raw exact-handle SHA-256 and ".v1" exists or bytes use the header plus chained 96-byte append-journal representation | initialize, start, recover, reserve, or close | KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE | zero times | old bytes are preserved and no directory, authority, state, history, or counter is imported or inferred | no provider entry, migration, fallback, repair, or key-publication response occurs |
      | 36 uniform allocation failure | any non-exhaustion allocator-boundary failure category described by this matrix is injected after encryption admission | perform ENCRYPT | the sole caller-visible allocator result is exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE without category or diagnostic | zero times unless a prior directory-fsynced reservation had already entered the provider | invalid or uncertain evidence remains fail closed and a prior durable successor remains burned | no allocator failure is exposed as exhaustion and no unauthorized output is released |
      | 37 explicit bounded nonclaims | a caller or operator asks whether UUIDs, checksums, one-file recovery, or successful restricted-local validation establish a deferred guarantee | inspect the supported contract | KMS reports only the bounded one-process owner-only host-local rename-authority guarantee | zero times | no unsupported history, migration, replica, rollback detector, replay record, or assurance evidence is created | no UUID nonce meaning, history, migration, multi-node, NFS, rollback, replay, HSM, FIPS, assurance, or compliance claim is made |

  @functional-requirement @non-functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-005
  Scenario: Preserve canonical multi-byte KeyHandle bytes in Nonce Authority v1
    Given a canonical KeyHandle uses the exact Unicode token "nønauth-🔐" for Nonce Authority v1
    When KMS performs Nonce Authority v1 serialization directly
    Then the Nonce Authority v1 keyHandle field contains the original strict UTF-8 bytes
    And parsing that authority preserves the exact KeyHandle

  @functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-005
  Scenario: Reject malformed UTF-16 at the Nonce Authority v1 text encoding boundary
    Given the Nonce Authority v1 key-handle text contains an unpaired high surrogate
    When KMS performs strict Nonce Authority v1 KeyHandle UTF-8 encoding directly
    Then the Nonce Authority v1 text encoder rejects malformed UTF-16 before authority serialization

  @functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-005
  Scenario: Bind the per-key directory digest to exact multi-byte KeyHandle bytes
    Given a canonical KeyHandle uses the exact Unicode token "nønauth-🔐" for its Nonce Authority directory namespace
    When KMS performs Nonce Authority v1 directory-name serialization directly
    Then the Nonce Authority v1 directory basename is derived from the exact UTF-8 token bytes

  @functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-005
  Scenario: Reject malformed UTF-16 at the Nonce Authority directory text boundary
    Given the Nonce Authority v1 directory key-handle text contains an unpaired high surrogate
    When KMS performs strict Nonce Authority v1 directory KeyHandle UTF-8 encoding directly
    Then the Nonce Authority v1 directory text encoder rejects malformed UTF-16 before hashing

  @functional-requirement @non-functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-006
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

  @functional-requirement @non-functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-007
  Scenario Outline: Withhold AES operation output until terminal key-use audit is durable
    Given authorization, lifecycle, intrinsic usage, configured policy, nonce allocation when applicable, and provider processing permit "<case>"
    When KMS applies the terminal audit release boundary
    Then <caller-outcome>
    And <audit-outcome>
    And <retry-or-replay-outcome>
    And the terminal event is a key-audit frame version 4 while the existing 8-byte format-1 outbox header and frame versions 1 through 3 remain byte-for-byte unchanged
    And KEY_USED_FOR_ENCRYPT has operation ENCRYPT and KEY_USED_FOR_DECRYPT has operation DECRYPT
    And frame version 4 uses a separate typed key-use event without adding nullable destruction fields to KeyAuditEvent
    And each version-4 terminal key-use event payload contains exactly these minimal fields:
      | field     | exact value                                      |
      | handle    | exact opaque KeyHandle                           |
      | caller    | caller identity                                  |
      | operation | ENCRYPT or DECRYPT matching the event type       |
      | scheme    | AES_256_GCM                                      |
      | outcome   | SUCCESS                                          |
      | timestamp | event timestamp                                  |
    And no terminal key-use event contains plaintext, ciphertext, envelope, nonce, tag, secret key, provider detail, exception, credential, transport identifier, AEAD operation identity, or replay identity
    And PolicyEvaluationId remains only configured-policy evaluation and denial identity

    Examples:
      | case                                                    | caller-outcome                                                                 | audit-outcome                                                                                           | retry-or-replay-outcome                                                                                       |
      | a successful ENCRYPT provider result                    | the MAGRAEAD envelope is released only after the terminal boundary succeeds   | durable KEY_USED_FOR_ENCRYPT precedes envelope release                                                   | the consumed nonce reservation remains committed                                                             |
      | a successful DECRYPT with final authentication          | the complete plaintext is released only after the terminal boundary succeeds  | durable KEY_USED_FOR_DECRYPT precedes plaintext release                                                  | the valid envelope is not marked as consumed                                                                  |
      | KEY_USED_FOR_ENCRYPT cannot be durably committed        | exactly ENCRYPTION_AUDIT_COMMIT_FAILURE is returned and the envelope is withheld | no encryption success is reported without the required durable terminal event                          | the already reserved nonce remains burned                                                                     |
      | KEY_USED_FOR_DECRYPT cannot be durably committed        | exactly DECRYPTION_AUDIT_COMMIT_FAILURE is returned and all plaintext is withheld | no decryption success is reported without the required durable terminal event                          | retry requires fresh authorization, lifecycle, intrinsic usage, configured policy, provider, and audit work  |
      | ENCRYPT is retried after response loss                  | the retry is a new operation and may return a different valid envelope         | a new successful operation requires its own terminal KEY_USED_FOR_ENCRYPT commitment                     | the retry consumes a new durable nonce reservation and receives no exact-result replay or idempotency         |
      | DECRYPT is retried with the same valid envelope         | the retry is a fresh admission that may return the same authenticated plaintext | a new successful operation requires its own terminal KEY_USED_FOR_DECRYPT commitment                   | no exact-result replay or operation idempotency is implied                                                    |
      | the same valid envelope is submitted again after success | the request is freshly admitted and may decrypt successfully again             | every successful decryption independently requires terminal KEY_USED_FOR_DECRYPT before plaintext release | successful GCM authentication provides no KMS-level valid-envelope anti-replay                               |

  @functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-007
  Scenario: Preserve an exactly 512-byte caller identity in a terminal key-use audit frame
    Given the terminal key-use audit caller identity is exactly 512 strict UTF-8 bytes
    And the terminal key-use audit outbox is empty
    When KMS serializes and commits the terminal key-use event
    Then one committed terminal event preserves the caller identity byte-for-byte
    And exactly one terminal event frame is forced

  @functional-requirement @partial @adr-0013 @REQ-KMS-ENCRYPTION-007
  Scenario Outline: Reject an unrepresentable caller identity before terminal audit mutation
    Given the terminal key-use audit caller identity is described as <callerIdentity> without embedding it in feature text
    And the terminal key-use audit outbox is empty
    When KMS serializes and commits the terminal key-use event
    Then the typed error "INVALID_AES_KEY_USE_AUDIT_EVENT" is returned after infrastructure admission
    And no terminal event frame or force is added and the empty outbox remains unchanged after reopen

    Examples:
      | callerIdentity                                                    |
      | one unpaired UTF-16 high surrogate                                |
      | one unpaired UTF-16 low surrogate                                 |
      | a low surrogate followed by a high surrogate in reverse order     |
      | 513 strict UTF-8 bytes                                             |
