# ADR 0013 — Establish bounded provider-neutral AES-256-GCM encryption with durable nonce allocation

## Status

Accepted.

Accepted on 2026-07-17. The user explicitly answered “yes” to accepting ADR 0013 and all selections listed in [Human Decisions and Deferred Work](#human-decisions-and-deferred-work). Before the first release, baseline `BL-MAGNONCE-RENAME-20260809-002` applied a naming-only namespace revision to the already accepted bounded single-file rename authority. Its canonical active term is **Nonce Authority v1**. The revision is not v2, a compatibility layer, a migration, a new backend, a new aggregate, a new repository, a new allocator, or a new persistence design. The mechanism remains the same bounded current-state repository with the same state, lifecycle, crash, concurrency, and durability semantics. These confirmations establish this ADR's decision lifecycle status; they do not establish implementation, validation, deployment, HSM, FIPS, assurance, or compliance.

Current declared Gherkin status (checked 2026-08-09 under baseline `BL-P0-SEMANTIC-20260808-001` after feature patch SHA-256 `f1c038d08913686a522017ebf8233fe9e23626a451ac0fb35dcbbbd6152ab313`): `REQ-KMS-KEY-LIFECYCLE-002`, `008`, and `REQ-KMS-ENCRYPTION-001`, `005`, `006`, `007` are `@partial` (6 declarations / 50 expanded cases) because Nonce Authority v1 and the affected manual serialization sites remain noncompliant with the repository's serialization-delegation gate. `REQ-KMS-PLAINTEXT-CUSTODY-017`, `REQ-KMS-KEY-POLICY-006`, and `REQ-KMS-ENCRYPTION-002`, `003`, `004` remain `@implemented-and-validated` (5 declarations / 47 expanded cases). This current declaration does not alter the Accepted lifecycle, erase the dated green semantic evidence below, or establish P0 completion, serialization or compliance conformance, production readiness, WORM assurance, or broader assurance.

## Context

KMS needs a bounded symmetric-encryption contract without exposing Java Cryptography Architecture (JCA), PKCS #11, or custody-provider vocabulary to consumers. Current executable requirements retain behavior-backed semantic evidence for eleven restricted-local slices while distinguishing that green evidence from the unresolved serialization gate: AES-256 generation with ordered durable admission; AES disablement, durable destruction, terminal handle reservation, historical-envelope denial, and nonce-exhaustion lifecycle boundaries; restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only; ordered AES policy admission through a typed provider-entry handoff; bounded canonical AES-256-GCM encryption; authenticated all-or-nothing decryption of a valid canonical MAGRAEAD v1 envelope; ordered intrinsic AES operation-usage denial through the real admission use case; uniform post-gate decryption-failure collapse with bounded request capture and parsing; the bounded Nonce Authority v1 allocation authority; permanent terminal nonce exhaustion with continued eligible decryption; and the complete terminal AES key-use audit, retry, and replay-boundary matrix:

* [`REQ-KMS-KEY-LIFECYCLE-002`](../../features/kms/key-lifecycle.feature) is currently `@partial` and covers restricted-local AES-256 generation and ordered durable admission only.
* [`REQ-KMS-KEY-LIFECYCLE-008`](../../features/kms/key-lifecycle.feature) is currently `@partial` with one case. Its exact boundary uses separate real restricted-local AES keys and canonical MAGRAEAD v1 envelopes to establish that `DISABLED` blocks `ENCRYPT` and `DECRYPT` before provider entry; `DESTROYING` durably closes both operations and drains earlier admissions; destruction unlinks the matching exact 32-byte `RAW_AES_256` custody object and fsyncs its containing directory before `DESTROYED`; the secret-free terminal tombstone permanently reserves the `KeyHandle` across restart; a retained copy of the destroyed key's historical envelope is rejected before restarted JCA entry; and terminal nonce exhaustion blocks only `ENCRYPT`, while real eligible historical `DECRYPT` succeeds without reading or mutating Nonce Authority v1.
* [`REQ-KMS-PLAINTEXT-CUSTODY-017`](../../features/kms/restricted-plaintext-custody.feature) is currently `@implemented-and-validated`. Its exact boundary is restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only.
* [`REQ-KMS-KEY-POLICY-006`](../../features/kms/key-policy.feature) is currently `@implemented-and-validated`. Its exact boundary is ordered authorization, committed-key metadata/lifecycle and intrinsic-usage gates, configured-policy evaluation and durable configured-denial handling, followed only on allowance by a typed void provider-entry handoff.
* [`REQ-KMS-ENCRYPTION-001`](../../features/kms/key-encryption.feature) is currently `@partial` with three expanded cases. Its exact boundary is real restricted-local AES-256-GCM encryption for plaintext lengths `0..1,048,576`: authorization, lifecycle, intrinsic-usage, and configured-policy admission retain one shared lifecycle lease through durable Nonce Authority v1 reservation, descriptor-bound recovery of schema-3 `RAW_AES_256` custody, infrastructure-only JCA `AES/GCM/NoPadding`, exact domain-derived canonical AAD, detached tag construction, MAGRAEAD v1 envelope construction, and force of the canonical local key-audit frame v4 before response release. Oversized plaintext is rejected before effects; malformed or failed provider and audit paths withhold output; and every durably burned nonce reservation remains burned.
* [`REQ-KMS-ENCRYPTION-002`](../../features/kms/key-encryption.feature) is currently `@implemented-and-validated` with one expanded case. Its exact boundary is authenticated all-or-nothing decryption of a valid canonical MAGRAEAD v1 AES-256-GCM envelope: the embedded and requested `KeyHandle` must match exactly; the exact canonical AAD is supplied as encoded; one lifecycle/admission lease spans committed descriptor-bound schema-3 `RAW_AES_256` custody, admission, provider authentication, the forced canonical local `KEY_USED_FOR_DECRYPT` key-audit frame v4, and plaintext release; and provisional provider plaintext remains withheld until `doFinal` authenticates the complete ciphertext and tag. Decryption does not read or change Nonce Authority v1.
* [`REQ-KMS-ENCRYPTION-003`](../../features/kms/key-encryption.feature) is currently `@implemented-and-validated` with two expanded cases. Its exact boundary is ordered intrinsic AES operation-usage denial for `ENCRYPT` and `DECRYPT` through the real admission use case: authorization and recovered `ENABLED` lifecycle precede the intrinsic check; the opposite usage does not grant the requested usage; and denial is typed `KEY_USAGE_DENIED`. The denied path leaves configured-policy snapshot access and denial audit, Nonce Authority v1 reservation, and AES provider entry untouched.
* [`REQ-KMS-ENCRYPTION-004`](../../features/kms/key-encryption.feature) is currently `@implemented-and-validated` with 18 expanded cases. After normal authorization, lifecycle, intrinsic `DECRYPT`, and configured `DECRYPT` policy gates, its exact boundary collapses attacker-controlled MAGRAEAD framing, exact-handle binding, wrong-key/nonce/ciphertext/tag, and provider-authentication failures to code-only `DECRYPTION_FAILED`, with no plaintext or diagnostic detail. Bounded request capture does not clone or retain oversized arrays, defensively copies bounded input once for execution, and passes malformed input through checked parsing before any provider invocation. Decryption leaves Nonce Authority v1 unchanged, while operational `DECRYPTION_AUDIT_COMMIT_FAILURE` remains distinct.
* [`REQ-KMS-ENCRYPTION-005`](../../features/kms/key-encryption.feature) is currently `@partial` with 37 expanded cases. Its exact boundary is the one-process, one-host, owner-only qualified Linux/local POSIX Nonce Authority v1 rename mechanism: libc `renameat2(RENAME_NOREPLACE)` through JNA 5.19.1, exact native-provider and mount-identity binding, externally governed attestation, constant-work recovery, positively classified stale-source retry, and Nonce Authority v1 lifecycle closure/drain coordination.
* [`REQ-KMS-ENCRYPTION-006`](../../features/kms/key-encryption.feature) is currently `@partial` with one case. Its exact boundary starts from a canonical, checksum-valid terminal Nonce Authority v1 state at `CLOSED(4294967296)` for the same `ENABLED`, dual-usage AES key. A later `ENCRYPT` returns exactly `ENCRYPTION_NONCE_EXHAUSTED` before successor UUID allocation, write, rename, directory fsync, encryption-provider invocation, terminal encryption audit, or output release, with no wrap, reset, reopen, fixed-field change, key copy, or key/lifecycle mutation. A `CLOSED` authority below terminal and invalid or ambiguous evidence remain `ENCRYPTION_NONCE_ALLOCATION_FAILURE`. The same key can still decrypt a historically valid same-key MAGRAEAD envelope through actual admission, custody, JCA authentication, terminal decryption audit, and plaintext release without reading or mutating Nonce Authority v1.
* [`REQ-KMS-ENCRYPTION-007`](../../features/kms/key-encryption.feature) is currently `@partial` with seven expanded cases. Its exact boundary is the restricted-local terminal key-use audit composition: successful `ENCRYPT` and `DECRYPT` outputs follow the matching durable canonical frame-v4 key-use events; exact operation-specific audit-commit failures withhold all output and retain an encryption nonce burn; a force-uncertain invocation withholds output; and encryption response-loss retry and repeated valid-envelope decryption perform fresh admission, provider work, and terminal audit. It provides no exact result replay or operation idempotency and no envelope consumption or valid-envelope anti-replay.
* [ADR 0012](0012-enforce-provider-neutral-configured-key-policy-with-durable-denial-audit.md) defines the provider-neutral configured-policy vocabulary and restricted-local durable denial semantics reused by the AES admission, encryption, and decryption slices. The ADR 0012 evidence alone does not establish decryption execution.

Across the 11 declarations and 97 expanded cases linked to this ADR, current Gherkin status is 6 declarations / 50 expanded cases `@partial` and 5 declarations / 47 expanded cases `@implemented-and-validated`. Historical promotion and semantic evidence remain applicable only at their explicitly stated behavior boundaries; green behavior does not satisfy the serialization-delegation gate. The promoted `REQ-KMS-ENCRYPTION-001` evidence establishes real encryption only within the documented qualified Linux, one-process, one-host, owner-only restricted-local scope. The promoted `REQ-KMS-ENCRYPTION-002` evidence establishes only authenticated all-or-nothing plaintext release for the valid-envelope path stated above. `REQ-KMS-ENCRYPTION-003` remains bounded to ordered intrinsic AES operation-usage denial, `REQ-KMS-ENCRYPTION-004` remains bounded to the 18 validated post-gate failure-collapse cases, and `REQ-KMS-ENCRYPTION-005` remains the separately bounded Nonce Authority v1 behavior. `REQ-KMS-ENCRYPTION-006` adds only the terminal-state exhaustion and continued eligible-decryption composition stated above; it does not establish an actual `2^32`-reservation loop or stored reservation history. `REQ-KMS-KEY-LIFECYCLE-008` composes the already bounded lifecycle, custody, Nonce Authority v1, JCA, and audit implementations only for its one validated restricted-local case. The uniform caller-visible result does not establish constant-time behavior, production ingress bounds, or a general side-channel or anti-oracle guarantee beyond the validated response collapse.

Behavior-backed execution of this ADR inventory does not establish production readiness or deployment; backup, restore, escrow, or another managed key copy; physical erasure or memory-forensic zeroization; HSM backing or FIPS validation; assurance, regulatory conformity, or compliance; protection against hostile rollback, hostile root, NFS, shared storage, snapshot or clone restoration; distributed, shared, multi-process, or multi-host operation; AEAD operation idempotency, exact successful-result replay, envelope consumption, or valid-envelope anti-replay; API authentication; WORM or external audit archive; or deployed end-to-end behavior.

Existing generated-key and restricted-custody contracts assume asymmetric material: a generated result has SubjectPublicKeyInfo (SPKI), and a custody object is PKCS #8 with a corresponding public key in the recovery index. Raw AES key material is neither SPKI nor PKCS #8. Nullable or empty SPKI and silent reinterpretation of an old asymmetric record would make that distinction ambiguous.

AES-GCM security requires nonce uniqueness for every encryption under one key. A random nonce alone does not provide a bounded crash and restart uniqueness argument. Persisting a counter after provider invocation permits reuse after a crash. A caller-supplied nonce moves a catastrophic invariant outside the KMS boundary.

This decision therefore establishes a restricted-local first slice with exact limits, an exact provider-neutral envelope, durable nonce reservation before provider entry, the admission order inherited from ADR 0012, and terminal audit release boundaries. It deliberately excludes result replay, distributed allocation, hostile rollback resistance, and broader assurance claims.

## Decision

### Scope and provider-neutral vocabulary

Key algorithm, per-operation encryption scheme, intrinsic key capability, and configured policy operation are independent closed vocabularies:

```text
KmsKeyAlgorithm.AES_256
KmsEncryptionScheme.AES_256_GCM
KmsKeyUsage.ENCRYPT
KmsKeyUsage.DECRYPT
PolicyOperation.ENCRYPT
PolicyOperation.DECRYPT
```

`AES_256` identifies the key material. `AES_256_GCM` is selected for an operation and is not persisted as the key algorithm. A key generated for ordinary round-trip use has intrinsic usages `{ENCRYPT, DECRYPT}`. Intrinsic `ENCRYPT` and `DECRYPT` are separate from one another, and configured-policy `ENCRYPT` and `DECRYPT` are also separate from one another.

Configured policy may narrow intrinsic capability but may not add it. An `ALLOW DECRYPT` rule does not allow `ENCRYPT`; an `ALLOW ENCRYPT` rule does not allow `DECRYPT`; and neither rule grants a usage absent from key metadata.

The first slice supports only `AES_256` with per-operation scheme `AES_256_GCM`. Provider names, mechanisms, slots, sessions, native codes, and custody representations remain internal.

### AES-256 generation and generated-key result variants

Restricted-local AES generation uses Java 21 `KeyGenerator("AES")`, explicitly initialized to 256 bits with the configured `SecureRandom`. Custody receives exactly the resulting 32 secret bytes behind an opaque `KeyHandle`.

Generated-key responses use a sealed result hierarchy with distinct variants:

```text
GeneratedAsymmetricKey(handle, metadata, subjectPublicKeyInfo)
GeneratedSecretKey(handle, metadata)
```

`GeneratedSecretKey` returns only the opaque handle and metadata containing `AES_256`, intrinsic usages `{ENCRYPT, DECRYPT}`, label, origin `GENERATED`, and lifecycle state `ENABLED`. It returns neither secret bytes nor SPKI/public-key bytes. The asymmetric variant continues to require SPKI rather than making SPKI nullable or empty.

Generation follows the existing ordered admission boundary:

```text
PENDING_AUDIT custody/index
→ durable KEY_CREATED
→ durable ENABLED transition
→ generation response
```

No generation response may be released before those durable stages complete in that order.

### Typed restricted-local custody, recovery, and legacy records

The restricted-local custody object for `AES_256` is typed secret material containing exactly 32 raw AES bytes. It is not PKCS #8. Raw AES custody requires a **new, explicit private-and-secret-material acknowledgement**. The existing private-key-only configuration property remains private-key-only and must not be reinterpreted as consent to store raw AES secret material. Operator-facing limitations must likewise name both private and secret key material.

Every newly typed custody-index record encodes `schemaVersion u16 = 3`. The schema meanings are exact:

| Schema | Interpretation |
|---|---|
| `1` | Existing live/metadata records; material is implicitly asymmetric PKCS #8 |
| `2` | Existing destruction records; historical material is implicitly asymmetric PKCS #8 |
| `3` | Explicitly typed records only |

A schema-3 frame places `recordType u8` and then `materialKind` immediately after `sequence`. `recordType u8` is encoded as:

```text
0 = LIVE_OR_METADATA
1 = DESTROYING
2 = TOMBSTONE
```

`materialKind` uses the existing unsigned-u32 length-prefixed field convention and contains exactly one strict, case-sensitive ASCII token:

```text
ASYMMETRIC_PKCS8
RAW_AES_256
```

The remaining existing metadata, digest, and framing fields retain their existing encodings. Schema 3 uses these lifecycle-scoped digest and checksum rules:

* Whenever a schema-3 `LIVE_OR_METADATA` record is the latest durable state, its kind-selected exact final custody object exists and its exact bytes match its `SHA-256` tagged digest.
* A schema-3 `DESTROYING` record preserves the preceding tagged digest and material context unchanged, verifies the object when present, and accepts post-unlink absence only with matching durable destruction intent, stable operation identity, and custody history.
* A schema-3 `TOMBSTONE` is accepted only after the kind-selected final custody object is absent and has empty digest-tag and digest fields.
* Every complete schema-3 frame verifies its checksum over `frameLength || body`.

Each schema-3 body also contains exactly once, in this order:

```text
nonceFixedFieldLength u32
nonceFixedField[nonceFixedFieldLength]
initialNextCounter u64
```

The new `u32` and `u64` fields are unsigned, and all multi-byte fields retain the custody index's network-byte-order encoding. The exact schema-3 material validation matrix is:

| Material kind | Algorithm | Custody object | SPKI | Nonce fixed field |
|---|---|---|---|---|
| `ASYMMETRIC_PKCS8` | currently exactly `EC_P256` | one complete PKCS #8 value | mandatory; private/public correspondence checked | absent |
| `RAW_AES_256` | exactly `AES_256` | exactly 32 raw bytes | zero length | exactly eight bytes on live records |

The nonce-field encoding further requires live AES length `8` and counter `0`; asymmetric length `0` and counter `0`; and tombstone length `0`, retained material kind, and no fixed-field bytes. Missing, duplicate, trailing, unknown, malformed, or misplaced schema-3 kind data fails the complete frame. Any record-type, kind, algorithm, custody-object, SPKI, nonce-field, digest, checksum, or length mismatch fails closed before publication, recovery, listing, reading, or cryptographic admission. A schema-3 AES record must durably store and bind the exact generated eight-byte fixed field and `initialNextCounter = 0`; executable custody and lifecycle contracts must assert both values on publication and recovery rather than merely describing a durable context binding.

Schemas 1 and 2 never contain or infer a material-kind field and preserve their historical implicit asymmetric PKCS #8 meanings. Legacy and typed asymmetric custody objects retain their existing `.pk8` paths. Raw AES custody objects use `.aes256`; the suffix is selected solely from the already validated schema and material kind. The reserved journal name `.custody-recovery-index-v1`, all legacy records and checksums, and their historical bytes remain unchanged. No existing record is silently reinterpreted, rewritten, migrated, or inferred to be AES material.

This custody remains the restricted development/bootstrap boundary established by ADRs 0007 and 0008. The format decision does not create encrypted software custody, production custody, or an HSM-backed store.

### Version-1 MAGRAEAD envelope

Version 1 uses this exact binary format. All multi-byte integers are unsigned and encoded in network byte order:

```text
magic[8]             = ASCII "MAGRAEAD"
formatVersion u8     = 1
schemeId u8          = 1  // AES_256_GCM; stable value, never a Java ordinal
flags u16            = 0
keyHandleLength u16
keyHandle UTF-8      = exact KeyHandle token bytes
nonce[12]
ciphertextLength u32
ciphertext[ciphertextLength]
tag[16]
```

The exact first-slice limits are:

```text
plaintext:       0..1,048,576 bytes
key handle:      current strict UTF-8 form, `1..255` bytes
nonce:           exactly 12 bytes / 96 bits
tag:             exactly 16 bytes / 128 bits
total envelope:  at most 1,048,877 bytes
caller AAD:      absent in version 1
```

The 1,048,877-byte envelope maximum is the sum of the fixed fields, the maximum 255-byte handle, the maximum 1,048,576-byte ciphertext, and the detached 16-byte tag. `ciphertextLength` counts only `ciphertext`; it does not include the tag. For this no-padding GCM profile, it is also the exact plaintext length.

The parser requires the exact total length implied by the fields. A canonical handle is defined only by byte-preserving strict UTF-8: decode with malformed and unmappable input rejection, then require the UTF-8 re-encoding to equal the original bytes exactly. There is no Unicode normalization, case folding, trimming, alias resolution, substitution, or replacement. The current contract requires a non-empty canonical `KeyHandle` token in the range `1..255` bytes; empty handles are invalid. The parser rejects trailing bytes, truncation, nonzero or unknown flags, unsupported versions or schemes, a non-canonical or oversized handle, a nonce or tag of any other size, and any length that exceeds the stated bounds. It validates every length and the checked total before slicing, copying, or allocating. No attacker-controlled length may drive an unchecked allocation, integer conversion, integer addition, or provider input.

### Canonical internal AAD

The exact byte sequence supplied to GCM as internal AAD is:

```text
magic
|| formatVersion
|| schemeId
|| flags
|| keyHandleLength
|| exact KeyHandle UTF-8 bytes
|| ciphertextLength
```

Every integer retains its envelope width and network-byte-order representation. After the strict decode and exact re-encode equality check above, the original opaque `KeyHandle` bytes are used without normalization, case folding, trimming, alias resolution, substitution, or replacement. This AAD binds the Magrathea envelope domain, format version, provider-neutral scheme, exact key handle, and exact ciphertext length. The nonce is not duplicated in AAD because it is already an authenticated GCM input and remains explicitly carried in the envelope.

Version 1 accepts no caller AAD. Adding caller AAD requires a later version and a separate canonical binding decision.

### Durable 96-bit nonce allocation and Nonce Authority v1

Every nonce has this exact deterministic shape:

```text
nonce = generated fixedField[64 bits] || unsigned big-endian counter[32 bits]
```

The 64-bit `fixedField` is generated with the key, identifies that key's single restricted-local encryption context, and is durably stored in its schema-3 custody record. The unsigned counter starts at zero. `NonceHighWater`/`nextCounter` means the first counter not yet reserved; a successful reservation selects the current value and advances it by exactly one. There are exactly `2^32` hard reservations per key. `nextCounter == 2^32` is permanent exhaustion: it cannot wrap, reset, or reserve another nonce.

The canonical active term and namespace are **Nonce Authority v1**. Baseline `BL-MAGNONCE-RENAME-20260809-002` changes names only: it preserves the existing bounded one-file mechanism and does not define v2, compatibility, migration, a new backend, a new aggregate, a new repository, a new allocator, or a new persistence design. The durable component remains a per-key **current-state repository**: the immutable authority bytes plus the sole checksummed state-bearing basename are its complete current state, and no transition or reservation history is retained. It is not an aggregate event store, WAL/idempotency store, audit-evidence store, transactional outbox, immutable document store, or projection.

Except for the exact active namespace tokens stated below, the revision leaves every field width, `authorityLength`, the `60..314`-byte bounds, the counter/UUID/checksum grammar, every state transition, same-source rename/crash/concurrency/fsync behavior, lifecycle closure, exhaustion, failure code, exact legacy-path rejection, and nonclaim unchanged.

#### Deployment and per-key directory

Nonce Authority v1 has exactly one active KMS process, on exactly one host, using a selected host-local POSIX filesystem. It has no cross-process allocator mode. The configured Nonce Authority root and every per-key directory are owned by the KMS operating-system account and have exact POSIX mode `0700`.

For strict canonical `KeyHandle` bytes `H`, let `L` be their unsigned-u16 network-byte-order length. The exact per-key directory basename is:

```text
nonce-authority-<D>.v1

D = lowercase-hex(
      SHA-256(ASCII "NONCE-AUTHORITY-DIR-V1" || L || H)
    )
```

`D` is exactly 64 lowercase hexadecimal characters. The directory is the single direct child `<configured Nonce Authority root>/nonce-authority-<D>.v1`; normalization, aliases, alternate roots, and nested handle-derived paths are forbidden. Its authority file independently binds `H`, so a digest collision, wrong-directory substitution, or custody mismatch fails closed.

#### Immutable authority bytes

A per-key directory contains exactly one bounded immutable authority file. All integers below are unsigned and encoded in network byte order:

```text
magic[8]                   = ASCII "NONCAUTH"
formatVersion u16          = 1
authorityLength u16        = 59 + keyHandleLength
flags u32                  = 0
checksumAlgorithmId u8     = 1  // SHA-256
keyHandleLength u16        = 1..255
fixedField[8]              = exact NonceFixedField bytes
keyHandle[keyHandleLength] = exact strict UTF-8 KeyHandle bytes
authorityChecksum[32]
```

The exact checksum is:

```text
authorityChecksum =
  SHA-256(
    ASCII "NONCE-AUTHORITY-V1"
    || every authority byte from magic through the final keyHandle byte
  )
```

The file length is therefore exactly `60..314` bytes. The authority file has exact POSIX mode `0600`, is a regular file owned by the KMS operating-system account, has link count exactly one, and is opened without following a symbolic link. Its bytes are written once during initialization, forced before publication, and never mutate during reservation, closure, or recovery. The complete checksum-valid file must bind the exact `KeyHandle` and exact eight-byte `NonceFixedField` from the live schema-3 custody state whose `initialNextCounter` is zero.

#### Recognized authority filename and state

Dynamic admission and high-water state exist only in the authority filename. The exact recognized basename grammar is this anchored, case-sensitive regular expression:

```text
\Anonce-authority-v1-(OPEN|CLOSED)-([0-9]{10})-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})-([0-9a-f]{64})\.authority\z
```

The fields, in order, are:

```text
state          = exact ASCII OPEN or CLOSED
decimalCounter = exactly ten ASCII decimal digits, zero-padded on the left
generation     = canonical lowercase 36-character UUIDv4 text
stateChecksum  = exactly 64 lowercase hexadecimal SHA-256 digits
```

`decimalCounter` is the canonical unsigned value `0000000000..4294967296`; values with another width, leading sign, whitespace, non-decimal character, or value above `4294967296` are invalid. The UUID text must decode to exactly 16 bytes with version bits `0100` and RFC 4122 variant bits `10`; it is a fresh internal transition/ABA token only. It is not a nonce component, key or lifecycle identity, authorization token, policy or operation identity, idempotency key, audit identity, or evidence of nonce uniqueness.

Let `A` be the validated 32-byte `authorityChecksum`, `S` be `0x00` for `OPEN` or `0x01` for `CLOSED`, `N` be `nextCounter` as unsigned-u64 network-byte-order bytes, and `G` be the 16 decoded UUID bytes. The filename checksum is exactly:

```text
stateChecksum = lowercase-hex(
  SHA-256(ASCII "NONCE-AUTHORITY-STATE-NAME-V1" || A || S || N || G)
)
```

The canonical filename rendering and this checksum bind the dynamic state to the immutable exact-handle/fixed-field authority. The UUID is replaced with a fresh UUIDv4 on every successful state transition.

The state invariants are exact:

* `OPEN` permits `nextCounter` only in `0..2^32 - 1`.
* A reservation from `OPEN(n)` selects counter `n`. Its only valid successor is `OPEN(n + 1)` when `n < 2^32 - 1`, or `CLOSED(2^32)` when `n == 2^32 - 1`.
* Lifecycle closure from `OPEN(n)` has only successor `CLOSED(n)` and consumes no counter.
* `CLOSED` permits `nextCounter` in `0..2^32` and has no successor. `CLOSED(2^32)` is permanent nonce exhaustion; `CLOSED(n)` below that value is lifecycle closure, not exhaustion.

Thus the last valid reservation selects counter `2^32 - 1` and durably produces `CLOSED(2^32)`. Counter exhaustion blocks only new `ENCRYPT`; it does not disable or destroy the key, reset the counter, or block historical `DECRYPT` while lifecycle and policy still permit decryption.

#### Initialization, transition, and recovery

Nonce Authority v1 initialization is part of AES key publication. After generation of the exact `NonceFixedField`, the implementation creates the owner-only per-key directory without following symbolic links, creates its initial authority file at a checksum-valid `OPEN(0)` filename with a fresh UUIDv4 and exact mode `0600`, writes and forces the complete immutable bytes, and fsyncs the per-key directory. Creation of the per-key directory also requires fsync of the configured Nonce Authority root. The schema-3 custody state must bind the same exact handle, fixed field, and `initialNextCounter = 0`. All of these conditions must be durable and revalidated before durable `KEY_CREATED`, before `ENABLED`, and before release of the generation response. Existing state, a path-type mismatch, or an incomplete or uncertain initialization fails closed; it is never treated as a new empty allocator.

After normal encryption admission, one optimistic reservation attempt performs this exact sequence:

1. Open the already selected per-key directory without symbolic-link traversal and revalidate the filesystem boundary, directory identity, custody binding, and current lifecycle eligibility.
2. Enumerate the directory. There must be exactly one non-dot entry, and it must be one checksum-valid recognized authority filename naming the one checksum-valid immutable authority file. Zero entries, multiple entries, any additional entry, or any malformed, invalid, or unsupported entry fails closed.
3. If the state is `CLOSED(2^32)`, return `ENCRYPTION_NONCE_EXHAUSTED` without provider entry. Any other `CLOSED` state is non-exhaustion allocator unavailability.
4. For `OPEN(n)`, select counter `n`, generate a fresh successor UUIDv4, calculate the only valid successor state and checksum, and atomically rename the exact observed source pathname to that absent successor pathname in the same directory without a replace-existing option. This exact-source rename is the optimistic state-transition linearization point. A temporary file renamed over a stable state pathname is never a compare-and-set and is forbidden.
5. If the source-missing/stale rename loses to another transition, discard the selected counter, reload and fully revalidate the one bounded file and its filename, and retry. Each reload and retry uses constant state and work independent of the counter value; it never reads reservation history. Destination collision, an outcome other than the qualified exact-source race, or any invalid reload fails closed.
6. After a successful rename, fsync the containing per-key directory. Only successful acknowledgement of that fsync permits construction of `fixedField || u32(n)` and provider entry.

A successfully renamed and directory-fsynced transition burns its selected counter. Provider failure, terminal-audit failure, withheld output, response failure, cancellation, or abandonment never rolls it back. No provider entry and no envelope are permitted before directory-fsync acknowledgement.

A rename failure other than a positively classified stale-source conflict, an uncertain rename acknowledgement, or an uncertain directory-fsync acknowledgement returns `ENCRYPTION_NONCE_ALLOCATION_FAILURE` for that invocation, with no provider entry and no output. The allocator is not reused until recovery reopens and validates the directory. Recovery examines exactly one recognized filename and exactly one immutable authority file of at most 314 bytes:

* If the old checksum-valid source state is the sole state, the attempted reservation did not advance and its counter was not exposed to a provider.
* If the checksum-valid successor is the sole state, its advanced `nextCounter` is authoritative and the selected counter remains burned even though the failed invocation produced no provider entry or output.
* Recovery fsyncs the containing directory before admitting another reservation. Failure to acknowledge that fsync remains allocation failure.
* Zero, multiple, additional, malformed, checksum-invalid, content-invalid, out-of-range, binding-mismatched, or otherwise ambiguous states fail closed. There is no state selection, truncation, reconstruction, repair, or fallback.

`ENCRYPTION_NONCE_ALLOCATION_FAILURE` is the sole caller-visible code for every non-exhaustion path, directory, ownership, permission, link, containment, local-filesystem qualification, I/O, rename, fsync, parse, binding, checksum, ambiguity, unsupported-state, lifecycle-closed, or integrity unavailability at this allocator boundary. Detailed diagnostics remain internal. `ENCRYPTION_NONCE_EXHAUSTED` is returned only for a fully valid `CLOSED(2^32)` state and remains distinct.

#### Lifecycle close and drain

AES disablement and destruction first close new operation admission through the per-key lifecycle coordination established by ADR 0010. Operations already admitted before that boundary remain tracked until they terminate. Nonce Authority v1 closure uses the same optimistic primitive: rename the exact observed `OPEN(n)` source to a fresh-token `CLOSED(n)` successor and fsync the containing directory before treating allocator admission as durably closed.

A reservation and closure can therefore compete only from the same exact observed `OPEN` source. If reservation wins, it burns `n`; closure's stale rename must reload and close the valid successor, unless the successor is already terminal `CLOSED(2^32)`. The already admitted operation may enter the provider only after its reservation's directory fsync, and closure waits for it to terminate. If closure wins, no counter is consumed; a competing reservation's stale rename reloads `CLOSED(n)`, returns allocation failure with no provider entry, and terminates as part of the drain. No operation admitted after the lifecycle closure boundary may attempt a reservation. Disablement or destruction proceeds past the ADR 0010 drain only after a checksum-valid `CLOSED` filename has been recovered and its containing-directory fsync acknowledged.

An uncertain closure transition uses the same one-file recovery. A sole valid old `OPEN(n)` means closure must be retried while new admission remains closed; a sole valid `CLOSED(n)` is authoritative after containing-directory fsync. Ambiguous or invalid state fails closed. Recovery of `CLOSED` never reopens allocation.

#### Filesystem and format boundary

Every startup, reservation, closure, and recovery revalidates that the configured root and per-key directory are contained at the selected normalized root, are real directories owned by the KMS account with exact mode `0700` and no ACL granting another account access, and contain no symbolic-link path component. The authority entry must be the sole non-dot entry, be contained directly in that directory, be a non-symbolic-link regular file owned by the KMS account with exact mode `0600`, no access-granting ACL, and link count one, and preserve stable identity across open and validation. Unsupported ownership, permissions, ACL, file type, link count, containment, entry inventory, or identity change fails closed.

The selected deployment must explicitly qualify and test its actual operating system, Java/native filesystem boundary, mount, and storage stack for atomic same-directory rename of the exact observed source such that only one contender can consume that source, and for crash persistence after fsync of the containing directory. It must reject network, shared, remotely cached, or otherwise unqualified filesystems. POSIX naming alone is insufficient; this ADR makes no portable POSIX or filesystem proof.

The rejected legacy regular-file basename has the exact grammar `nonce-<64hex>.v1`, where `<64hex>` is exactly `lowercase-hex(SHA-256(H))` and `H` is the exact KeyHandle UTF-8 byte sequence. That old path under the configured root, any file using the pre-clarification branded wire namespace, and every other earlier nonce-journal representation are unsupported input. Initialization, startup, and recovery check the handle-derived old path and fail closed if it exists. This naming-only pre-first-release definition is Nonce Authority v1 itself. There is no v2, compatibility, migration, import, fallback, repair, truncation, replay of earlier transitions, or reinterpretation of earlier bytes; the pre-clarification namespace is not an alias. Detection fails closed before provider entry.

This contract makes no claim for NFS or another shared filesystem, multi-node or multiple-host operation, multiple active KMS processes, active/standby operation, failover, allocator transfer, or distributed allocation. Its same-source transition relies on one active process and an owner-only directory and makes no claim against a hostile concurrent writer, privileged pathname replacement or file mutation, privileged rollback, snapshot restore, clone, backup/restore, or coordinated state replacement. The checksums detect ordinary corruption; they are not MACs. Copying or restoring key and allocator state can reuse a nonce and violate GCM security.

Nonce Authority v1 provides no AEAD operation idempotency, exact-result replay, response-loss replay, valid-envelope anti-replay, authorization proof, compliance evidence, HSM assurance, or FIPS claim. Those nonclaims are not changed by the UUIDv4 transition token.

### Admission order and uniform decryption failure

Encryption and decryption preserve ADR 0012's relative gate order:

```text
authorization
→ lifecycle eligibility
→ intrinsic ENCRYPT or DECRYPT usage
→ configured ENCRYPT or DECRYPT policy
→ provider invocation
```

A denial stops every later gate and provider entry. Missing intrinsic capability returns `KEY_USAGE_DENIED`. A configured denial returns `KEY_POLICY_DENIED` only after the ADR 0012 `POLICY_DENIED_OPERATION` commitment; exact denial replay, `POLICY_EVALUATION_ID_CONFLICT`, snapshot-unavailable/invalid outcomes, and no-provider-after-denial semantics remain unchanged. `PolicyEvaluationId` remains only the policy-evaluation and denial identity; it is not an encryption/decryption operation identity.

The implemented and validated `REQ-KMS-ENCRYPTION-003` boundary exercises only the intrinsic-usage denial path for requested `ENCRYPT` and `DECRYPT` through the real `PolicyEnforcedAesOperationAdmissionUseCase`. Successful authorization and recovery of `ENABLED` key metadata precede the operation-specific intrinsic check. A key carrying only the opposite usage does not gain the requested usage, and the use case returns typed `KEY_USAGE_DENIED` without touching configured-policy snapshot access or denial audit, Nonce Authority v1 reservation, or AES provider entry.

The implemented `REQ-KMS-KEY-POLICY-006` boundary stops at policy admission and typed provider entry. `PolicyEnforcedAesOperationAdmissionUseCase` authorizes the requested operation, recovers committed custody metadata for the requested handle, rejects a recovered-handle mismatch, checks `KeyLifecycleState.permitsCryptographicUse()`, and then checks the operation-specific `KeyMetadata.permitsEncryption()` or `permitsDecryption()` intrinsic gate. An intrinsic denial performs no configured-denial replay lookup, snapshot read, denial commit, or provider entry. After the intrinsic gate, the use case first reconciles an exact committed configured denial; absent a replay, it reads and evaluates exactly one pinned active `PolicySnapshot`. No-match and explicit-deny decisions use the real restricted-local denial outbox: the event force and matching commit-marker force precede release of `KEY_POLICY_DENIED`, while exact denial replay preserves the canonical durable bytes and performs no new snapshot read, commit, or provider entry.

The policy-only `admitEncrypt` and `admitDecrypt` paths reach the matching void `AesProviderEntryPort.enterEncrypt(KeyHandle, KmsEncryptionScheme)` or `enterDecrypt(KeyHandle, KmsEncryptionScheme)` method. The `REQ-KMS-KEY-POLICY-006` acceptance boundary instruments that call; by itself it has no cryptographic input or return value and establishes no JCA `Cipher`; encryption/decryption result; nonce or Nonce Authority v1 behavior; MAGRAEAD, AAD, ciphertext, tag, or plaintext behavior; terminal key-use audit; operation idempotency or successful-result replay; production readiness; authentication; HSM support; or compliance. The separately validated `REQ-KMS-ENCRYPTION-005` Nonce Authority v1 mechanism does not add cryptographic input or a result to that policy-only boundary.

The `REQ-KMS-ENCRYPTION-001` encryption path composes beyond that boundary through `executeAdmittedEncrypt`, retaining the authoritative lifecycle lease while it uses the recovered committed custody context, reserves a durable nonce, performs the restricted-local provider operation, forces the successful-encryption audit frame, and authorizes response release. This composition establishes only the bounded encryption behavior stated for `REQ-KMS-ENCRYPTION-001`; it does not add decryption behavior or broaden the policy-only requirement.

For decryption, the requested `KeyHandle` is subject to the normal authorization, lifecycle, intrinsic `DECRYPT`, and configured `DECRYPT` gates before any attacker-controlled envelope diagnostic is released. After those normal gates, every attacker-controlled framing, binding, and authentication failure returns exactly:

```text
DECRYPTION_FAILED
```

This uniform result includes malformed or oversized envelopes; unsupported version, scheme, or flags; embedded/requested `KeyHandle` mismatch; wrong key; altered AAD-bound header; altered nonce, ciphertext, or tag; truncation; trailing bytes; JCA `AEADBadTagException`; and equivalent provider authentication failures. The response does not reveal which condition occurred and exposes no provider exception, mechanism, native code, or diagnostic.

The implemented and validated `REQ-KMS-ENCRYPTION-004` boundary exercises all 18 attacker-controlled framing, exact-handle binding, wrong-key/nonce/ciphertext/tag, and provider-authentication cases after the normal gates. Every such case throws a code-only `DECRYPTION_FAILED` with null message and cause, disabled stack-trace creation and suppression, no diagnostic, and no plaintext. Malformed inputs are rejected before provider invocation. Request capture reads only the actual array length before representing oversized input with a shared empty rejection marker, so an oversized submitted array is neither cloned nor retained; bounded input is defensively copied once for use-case execution and is not cloned again before checked parsing. Parsing validates declared lengths and checked totals before slicing, copying, allocating, conversion, addition, or provider input. These are bounded capture, parsing, and caller-visible failure-shape properties, not claims of constant-time behavior or production ingress enforcement.

No plaintext byte may cross the provider/application release boundary until final tag verification succeeds. Any provisional output from a provider `update` call remains internal and is discarded unless `doFinal` authenticates the complete input. Failure returns no partial plaintext. Decryption does not read or mutate Nonce Authority v1. An authenticated decrypt followed by terminal-audit failure remains the distinct operational `DECRYPTION_AUDIT_COMMIT_FAILURE`; it is not collapsed into `DECRYPTION_FAILED`.

### Terminal audit release boundaries, retry, and replay

Generation retains durable `KEY_CREATED`. A successful encryption requires durable terminal `KEY_USED_FOR_ENCRYPT` before the envelope is released. A successful decryption requires durable terminal `KEY_USED_FOR_DECRYPT` before plaintext is released. If the encryption event cannot be durably committed, the envelope is withheld, the nonce remains burned, and the sanitized terminal result is exactly:

```text
ENCRYPTION_AUDIT_COMMIT_FAILURE
```

If the decryption event cannot be durably committed, all plaintext is withheld and the sanitized terminal result is exactly:

```text
DECRYPTION_AUDIT_COMMIT_FAILURE
```

A validly authenticated decrypt followed by terminal-audit failure is an operational audit failure, not `DECRYPTION_FAILED`; `DECRYPTION_FAILED` remains reserved for attacker-controlled framing, binding, and authentication failure.

The key-audit outbox extends `RestrictedLocalKeyAuditOutboxAdapter`, not the signing-specific outbox. It preserves the existing 8-byte format-1 header and canonical frame versions 1 through 3 byte-for-byte. Frame version `4` adds event types `KEY_USED_FOR_ENCRYPT` and `KEY_USED_FOR_DECRYPT`; the event type has the matching `ENCRYPT` or `DECRYPT` operation, and the payload has exactly the six fields listed below. A separate typed key-use event is required; nullable destruction fields must not be added to `KeyAuditEvent` for this purpose.

Each version-4 terminal key-use event **MUST** contain exactly these minimal payload fields:

```text
handle    = exact opaque KeyHandle
caller    = caller identity
operation = ENCRYPT or DECRYPT, matching the event type
scheme    = AES_256_GCM
outcome   = SUCCESS
timestamp = event timestamp
```

It contains no plaintext, ciphertext, envelope, nonce, tag, secret key, provider detail, exception, credential, transport identifier, AEAD operation identity, replay identity, or `PolicyEvaluationId`. `KeyAuditOutboxFailure` is translated only at the encrypt/decrypt use-case boundary to the corresponding sanitized operation-specific failure code above. A force-uncertain terminal event may appear as a complete frame after reopen, but the current invocation still withholds all output: without AEAD operation identity or exact result replay, it neither rediscovers nor releases an envelope or plaintext.

A future secret-minimized `KEY_DECRYPTION_FAILED` may record only the same uniform outcome and no detailed failure reason; it is not required by this first slice.

This first slice provides no exact result replay or operation idempotency:

* retrying encryption is a new operation, consumes a new durable nonce reservation, and may return a different valid envelope;
* retrying decryption is a fresh admission and may decrypt the same valid envelope again;
* `PolicyEvaluationId` replays configured denials only and is not an AEAD operation identity; and
* successful GCM authentication does not prevent replay of a valid envelope.

ADR 0011-grade intent, exact-result storage, response-loss replay, and audited operation identity are deferred. KMS-level valid-envelope anti-replay is also deferred. It would require a separately defined message identity in AAD and durable replay state.

### Lifecycle, disablement, destruction, and tombstones

`PENDING_AUDIT`, `ENABLED`, and `DISABLED` semantics apply equally to AES keys. `DISABLED` blocks both new `ENCRYPT` and new `DECRYPT` before AES provider entry. Nonce exhaustion blocks only new `ENCRYPT`; an otherwise eligible historical `DECRYPT` remains admissible and neither reads nor mutates Nonce Authority v1.

`DESTROYING` durably closes new AES `ENCRYPT` and `DECRYPT` admission and drains operations admitted before that boundary according to ADR 0010. Restricted-local destruction verifies and unlinks the matching exact 32-byte `RAW_AES_256` custody object and fsyncs its containing directory before `DESTROYED` is committed. The secret-free terminal tombstone permanently reserves the opaque `KeyHandle` across restart and retains no secret key, plaintext, ciphertext, envelope, nonce, or tag.

After `DESTROYED`, submitting the retained historical envelope—or another copy of that envelope—fails before JCA provider entry. Destroying the KMS custody object cannot erase an independently governed copy of the secret key; this ADR defines no such key copy, backup, restore, escrow, or managed-copy process.

Filesystem unlink, directory fsync, JVM object release, and attempted byte-array overwrite do not establish physical erasure, memory-forensic zeroization, forensic irrecoverability, removal from journals, snapshots, backups, or restored clones, protection from hostile rollback, FIPS validation, HSM assurance, regulatory conformity, compliance, production deployment, or distributed operation.

### Java 21 JCA and future PKCS #11 mappings

The implemented restricted-local Java 21 encryption and decryption infrastructure mappings remain internal:

```java
Cipher.getInstance("AES/GCM/NoPadding")
new GCMParameterSpec(128, nonce)
cipher.updateAAD(canonicalAad)
cipher.doFinal(...)
```

Generation internally uses `KeyGenerator("AES")` initialized to 256 bits with the configured `SecureRandom`. The KMS boundary exposes `AES_256`, `AES_256_GCM`, the envelope, and stable provider-neutral outcomes—not JCA transformation names or exceptions.

A future PKCS #11 adapter maps internally to `CKM_AES_GCM` and `CK_GCM_PARAMS` with the exact 12-byte IV, canonical AAD, and `ulTagBits = 128`. Although PKCS #11 permits broader parameter values, the KMS v1 profile does not. A future token-key mapping would use separate encrypt/decrypt attributes and would normally keep token keys private, sensitive, and non-extractable.

This mapping reserves an interoperability direction only. It does not claim that a PKCS #11 adapter, token integration, HSM support, module validation, key migration, operational assurance, or compliance exists.

## Consequences

The domain distinguishes stable key material identity from the operation mode and supports least-privilege intrinsic and configured-policy decisions. Secret-key generation no longer requires a fictitious public key, while asymmetric responses retain a mandatory SPKI.

The envelope is self-describing, bounded, provider-neutral, and authenticated against its exact handle, format, scheme, and ciphertext length. Its fixed v1 contract limits future changes: caller AAD, another scheme, a larger handle, different limits, or new flags require a compatible new version rather than reinterpretation.

Durable high-water advancement before provider entry prevents concurrent operations in the one active KMS process from reusing a committed counter across ordinary crashes and restart. It adds an exact-source same-directory rename and containing-directory fsync to every encryption. Failed or abandoned operations consume nonce capacity after durable advancement, and exhaustion is permanent after exactly `2^32` reservations.

Uniform post-gate `DECRYPTION_FAILED` and all-or-nothing plaintext release reduce oracle and unauthenticated-plaintext risks, at the cost of less detailed caller diagnostics. Internal operational telemetry must preserve the same secrecy boundary.

Terminal audit durability is part of successful output latency and availability. A response-loss retry can repeat a logical operation because exact terminal result replay and anti-replay are intentionally absent.

The decision remains restricted-local. Its nonce guarantee depends on one active KMS process, one host, the qualified local-filesystem semantics, and an owner-only per-key directory; it does not survive hostile mutation, rollback, restore, or duplicated active state.

## Alternatives Considered

**Represent `AES_256_GCM` as the key algorithm.** Rejected because GCM is an operation scheme. Combining it with key material prevents independent per-operation scheme selection and leaks provider-mode concerns into key metadata.

**Use aggregate `ENCRYPT_DECRYPT` usage.** Rejected because it prevents least-privilege keys and independent configured-policy admission. `ENCRYPT` and `DECRYPT` remain separate at both intrinsic and policy layers.

**Use nullable or empty SPKI for generated secret keys.** Rejected because absence would be ambiguous and would weaken the asymmetric result contract. Sealed asymmetric and secret variants make the distinction exhaustive.

**Store raw AES bytes as PKCS #8 or reinterpret existing asymmetric records.** Rejected because raw AES material is not PKCS #8 and silent reinterpretation is unsafe. A versioned material kind preserves legacy asymmetric meaning and fails closed on ambiguity.

**Use a random 96-bit nonce without durable state.** Rejected because it provides no exact bounded uniqueness argument across crashes, restart, and concurrent operations.

**Accept caller-supplied nonces.** Rejected because catastrophic uniqueness responsibility would cross the KMS trust boundary and could not be enforced for all callers.

**Persist the counter after provider invocation.** Rejected because a crash after encryption and before durable state advancement could reuse the same nonce after restart.

**Use the earlier growing transition journal, historically named MAGNONCE.** Rejected before first release because per-reservation history makes terminal recovery and storage grow with the counter. Nonce Authority v1 is instead the bounded immutable authority file plus checksummed same-source filename transition defined here; earlier bytes and filenames are unsupported rather than migrated.

**Permit provider defaults or broader GCM parameters.** Rejected because provider-dependent nonce/tag behavior would break the fixed provider-neutral profile.

**Return detailed wrong-key, tag, framing, or scheme errors.** Rejected because differentiated attacker-controlled failures create an oracle. They collapse to `DECRYPTION_FAILED` after normal gates.

**Add exact-result replay and valid-envelope anti-replay to v1.** Deferred because operation identity, retained exact results, response-loss recovery, message identity, and durable replay state materially expand the first slice.

## Human Decisions and Deferred Work

### Acceptance list

The user's explicit acceptance on 2026-07-17 confirms all of these selections. The wire-level and executable-contract details added here refine those accepted selections; they do not reopen the ADR lifecycle.

- [x] `AES_256` as key algorithm and `AES_256_GCM` as the independent per-operation scheme.
- [x] Separate intrinsic and configured-policy `ENCRYPT` and `DECRYPT` values; no aggregate `ENCRYPT_DECRYPT` contract.
- [x] Sealed `GeneratedAsymmetricKey(handle, metadata, subjectPublicKeyInfo)` and `GeneratedSecretKey(handle, metadata)` results.
- [x] Exact schema-3 typed custody with `ASYMMETRIC_PKCS8` and `RAW_AES_256`, durable eight-byte AES fixed-field binding at initial counter zero, a distinct `.aes256` object suffix, a new private-and-secret-material acknowledgement, and unchanged legacy schema-1/2 asymmetric records.
- [x] Ordered generation release only after `PENDING_AUDIT → KEY_CREATED → ENABLED` is durable.
- [x] Exact network-order MAGRAEAD v1 envelope, one-MiB plaintext limit, 1..255-byte handle range, 1,048,877-byte total limit, 96-bit nonce, 128-bit tag, canonical internal AAD, and no caller AAD.
- [x] `generated fixedField[64] || unsigned counter[32]`, the exact owner-only per-key Nonce Authority v1 directory, bounded immutable authority bytes, checksummed `OPEN`/`CLOSED` filename state, same-source rename and containing-directory-fsync transitions, constant-state recovery, one active KMS process on one host, and exactly `2^32` hard reservations.
- [x] ADR 0012 gate ordering, uniform post-gate `DECRYPTION_FAILED`, and no partial plaintext.
- [x] Key-audit frame v4 terminal `KEY_USED_FOR_ENCRYPT` and `KEY_USED_FOR_DECRYPT` events, exact minimal key-use fields, operation-specific audit-commit failures, and output withholding without ADR 0011-grade operation identity, exact result replay, or idempotency.
- [x] No KMS-level valid-envelope anti-replay in version 1.
- [x] Restricted-local lifecycle, destruction, tombstone, rollback, and assurance boundaries stated in this ADR.

### Deferred work

The following are explicitly outside this decision and require separate requirements and, where architectural, separate ADRs:

* audited AEAD operation identity, intent, exact terminal-result storage, idempotent result lookup, and response-loss replay;
* KMS-level valid-envelope anti-replay and its message identity, AAD binding, replay-state retention, and lifecycle;
* distributed nonce allocation, shared-filesystem or cross-host allocation, multiple active processes or authorities, allocator transfer, and active/standby failover;
* protection against hostile writers, privileged pathname or file mutation, snapshot restore, backup/restore, key/allocator cloning, and coordinated rollback;
* encrypted software custody and its key hierarchy, recovery, migration, and destruction semantics;
* PKCS #11/HSM implementation, key provisioning/migration, device/session failure semantics, operational assurance, module validation, FIPS claims, regulatory conformity, and compliance evidence;
* external immutable/WORM audit delivery, anchoring, acknowledgement, retention, legal hold, export, and deletion policy; and
* production authentication, authorization, deployment, monitoring, backup, restore, escrow, managed-copy disposition, and incident response.

`REQ-KMS-KEY-LIFECYCLE-003` RSA import is a separate placeholder requiring its own ADR. It must decide RSA taxonomy and algorithm-policy acceptability, import formats and structural validation, authorization and stable operation identity, plaintext-ingestion and memory risks, `IMPORTED` metadata, software versus PKCS #11 import, sensitive/non-extractable attributes, audit, retry, crash, rejection, and destruction semantics. Its current Gherkin remains a separate `@placeholder` with `@needs-adr`; this ADR does not modify it or any other Gherkin.

## Evidence

Naming-evidence note (checked 2026-08-09): this ADR update records only the accepted naming baseline; it does not claim that the revised namespace is implemented or semantically validated. The token `MAGNONCE` remains below only in dated historical run descriptions and evidence statements whose wording, identifiers, artifact names, commits, and hashes are intentionally preserved.

Decision acceptance evidence: on 2026-07-17, the user explicitly answered “yes” to accepting ADR 0013 and all selections in the acceptance list. This establishes the `Accepted` lifecycle status only; it is not implementation or validation evidence.

The following is design source evidence for this accepted decision. Sources reviewed on 2026-07-16:

* [NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final) defines GCM, authenticated additional data, tag handling, and the security requirement for IV uniqueness.
* [RFC 5116 — An Interface and Algorithms for Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116) defines AEAD interfaces and the recommended deterministic 96-bit nonce construction using fixed and counter fields.
* [Java SE 21 `Cipher`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Cipher.html) documents `AES/GCM/NoPadding`, AAD ordering, and authenticated decryption behavior.
* [Java SE 21 `GCMParameterSpec`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/spec/GCMParameterSpec.html) defines the tag-length and IV parameter mapping.
* [OASIS PKCS #11 Cryptographic Token Interface Base Specification Version 3.1](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html) defines `CKM_AES_GCM`, `CK_GCM_PARAMS`, AES object attributes, and separate encrypt/decrypt capabilities.

Implementation and semantic-validation evidence covers `REQ-KMS-KEY-LIFECYCLE-002` and `008`, `REQ-KMS-PLAINTEXT-CUSTODY-017`, `REQ-KMS-KEY-POLICY-006`, and `REQ-KMS-ENCRYPTION-001` through `007`, each only at its stated boundary. The lifecycle evidence was independently checked on 2026-07-17 at commit `02ad1c3ec22db94939fe23f03239b57d297745cc`: `mvn -Pcoverage -Djacoco.version=0.8.14 -Dtest=KmsAesGenerationCucumberTest -Dsurefire.failIfNoSpecifiedTests=false clean verify` passed its one scenario and 26 steps on OpenJDK 21.0.11.

The custody evidence was independently checked on 2026-07-17 through promotion commit `09a59601ed65c7b749eff6e144d52825c7da5df4`. The reactor-safe focused command `scripts/verify-kms-acceptance-tests -Dtest=RestrictedPlaintextTypedCustodyMaterialCucumberTest -Dsurefire.failIfNoSpecifiedTests=false` passed 18 scenarios and 522 hook-inclusive steps. Commit `944d85e` gave this runner its current `RestrictedPlaintextTypedCustodyMaterialCucumberTest` name; the `CucumberTest` suffix matches the acceptance module's Surefire aggregate include pattern, so these scenarios are included in ordinary aggregate KMS acceptance execution rather than remaining in a detached characterization runner.

The AES policy-admission implementation and Gherkin were re-read, and its focused semantic validation was rerun on 2026-07-18 at promotion commit `dde33d786c8b7d4774b6f117e2380ab1d5b31a2b`. `scripts/verify-kms-acceptance-tests -Dtest=KmsAesPolicyGateCucumberTest -Dsurefire.failIfNoSpecifiedTests=false` passed all eight expanded scenarios: 104 Gherkin steps plus 48 inherited hooks, reported as 152 passing Cucumber steps. Implementation commit `8bf466145b222f86e6a59e14e4c5166ce4e6d193` supplies [`PolicyEnforcedAesOperationAdmissionUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/encryption/PolicyEnforcedAesOperationAdmissionUseCase.java) and the void [`AesProviderEntryPort`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/encryption/AesProviderEntryPort.java). The acceptance composition uses the actual [`RestrictedLocalPolicyDenialAuditOutboxAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/audit/RestrictedLocalPolicyDenialAuditOutboxAdapter.java) and file-channel durability for denial event and commit-marker forces; only the provider-entry port is instrumented.

The `REQ-KMS-ENCRYPTION-005` implementation was checked on 2026-07-19 at implementation HEAD `8e2989b` and status promotion `6daf202`. Focused `KmsNonceAllocationCucumberTest` validation passed 37/37 scenarios and 1369/1369 steps; full KMS validation passed 478 tests with zero failures. Independent semantic/security review was `PASS`. Coverage was `PASS` at 1115/1235 lines (90.3%) and 371/494 branches (75.1%), with no meaningful security gaps. The dataset was unchanged and valid.

The `REQ-KMS-ENCRYPTION-003` acceptance evidence was checked on 2026-07-19 at implementation HEAD `f9a9846edebe18b93b2dd1142e10ce66f05d9879` and status promotion `3a3d421135217cb802f4fdefd3df2decdf6840ba`. `mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsAesIntrinsicUsageCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test` passed 2/2 focused scenarios and 30/30 reported steps. Independent semantic review and coverage review each returned `PASS`; full KMS validation reported 517 tests with zero failures and zero errors; and full Maven validation returned `PASS`. This evidence is limited to the two ordered intrinsic-usage denial cases through the real admission use case and by itself does not establish an AES-GCM operation or provider result.

The `REQ-KMS-ENCRYPTION-001` evidence was checked on 2026-07-19 through final implementation and hardening commit `d87af3196ab86adb727031f17bdf2486650e1034` and status-only promotion `01558cd64187ae61284e232220f8f0119022f847`. Domain JavaSpec RED `a066c04b59ee4d2af1be9a849b5d6c62f795012a` and GREEN `5596e03ea6ef4a759e0233f8d1e2078d6eb33154`, together with curated dataset episode [`0078-magraead-pre-provider-canonical-aad`](../dataset/artifacts/0078-magraead-pre-provider-canonical-aad/), establish the exact domain-derived pre-provider AAD behavior. Story evidence began with focused RED `282a95f541ff84b76cf0456dee2c7424b0cce2f6`, included security REDs `fdbd479c3ed8b6f2d8cd27ff378061986dfd5797` and `d2dc84ffb39f055ed92a974ac449ab01574d20e0`, and reached final hardening at `d87af31`. Focused `KmsCanonicalEncryptionCucumberTest` validation passed 3/3 scenarios and 48/48 reported steps. Full KMS validation passed 65 JavaSpec examples and 556 acceptance tests; independent semantic/security review and coverage review returned `PASS`; full Maven and coverage validation returned `PASS`; and dataset validation confirmed 78 episodes, seven incidents, and 91 manifest entries valid.

This evidence establishes [`EncryptContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/encryption/EncryptContentUseCase.java), the infrastructure-only [`RestrictedLocalJcaAesGcmEncryptionAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/encryption/RestrictedLocalJcaAesGcmEncryptionAdapter.java), the historical `MagraeadEnvelope` AAD and envelope construction (current source successor [`AuditEnvelope`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/encryption/AuditEnvelope.java)), and canonical successful-encryption frame-v4 force through [`RestrictedLocalKeyAuditOutboxAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/audit/RestrictedLocalKeyAuditOutboxAdapter.java), only within the stated restricted-local boundary. Oversized input is rejected before effects. Provider-result malformation, provider failure, and terminal-audit failure withhold output; any reservation already durably advanced remains burned. The checks do not establish the full key-use audit matrix or retry semantics, or any broader deployment and assurance claim.

The `REQ-KMS-ENCRYPTION-002` evidence was checked on 2026-07-19 through focused RED commit `6c04509c10d09a1ce85e1ba8fb80d89d5140e271`, GREEN implementation commit `229ba725849e9312af9e885230004273e6761ef7`, durable coverage commit `87046ac6caeef9031cd504ba7cc0fe821877468c`, and status-only promotion `a29eccf57b3ce42269fb87f48aa0849cf3d61466`. Independent semantic/security review and independent coverage review each returned `PASS`. The full Java 21 reactor report passed 65 KMS JavaSpec examples and 595 KMS Surefire tests with zero failures and zero errors; the X.509 modules also passed 16 JavaSpec examples and 35 Surefire tests. Focused regression validation for `REQ-KMS-ENCRYPTION-001`, `REQ-KMS-ENCRYPTION-003`, and `REQ-KMS-ENCRYPTION-005` passed. Coverage review reported 51/51 lines and 8/8 branches for [`DecryptContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/encryption/DecryptContentUseCase.java), and 57/59 lines and 23/30 branches for the infrastructure-only [`RestrictedLocalJcaAesGcmDecryptionAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/encryption/RestrictedLocalJcaAesGcmDecryptionAdapter.java).

This evidence establishes only the valid-envelope `REQ-KMS-ENCRYPTION-002` path. The exact requested and embedded handle are bound; canonical AAD is supplied exactly as encoded; the lifecycle/admission lease remains held across descriptor-bound committed schema-3 `RAW_AES_256` custody and the complete operation; provisional plaintext from provider `update` remains internal until `doFinal` authenticates the complete ciphertext and tag; and the canonical local `KEY_USED_FOR_DECRYPT` frame v4 is forced before plaintext release. MAGNONCE is neither read nor mutated by decryption. By itself, this valid-envelope evidence did not establish `REQ-KMS-ENCRYPTION-004`, `006`, or `007`, or `REQ-KMS-KEY-LIFECYCLE-008`; the separate `REQ-KMS-ENCRYPTION-004` evidence follows.

The `REQ-KMS-ENCRYPTION-004` evidence was checked on 2026-07-19 through focused RED commit `50f059514081923f7e0e47a5ce4623573db0c102`, initial GREEN commit `9005ef5a67bfae365017df2a0ce146db43fa5115`, corrective RED commit `0c6e803a47264458d17752dd109a795ac7ef134e`, bounded-request-capture correction commit `ec89748899e5cabedb8edd9b5180fd43ff504038`, and status-only promotion `9c43939239b0d8799a79c957e467a55dc3e18b24`. Independent semantic/security review of the initial GREEN found unchecked oversized-array clones before parser bounds validation; the corrective RED exposed that allocation-sensitive defect, and the correction changed request capture to inspect only length before selecting a non-retaining rejection marker for oversized input, while bounded input is defensively copied once and passed privately to checked parsing without a second execution-time clone.

At correction commit `ec89748899e5cabedb8edd9b5180fd43ff504038`, independent semantic/security re-review and independent coverage review returned `PASS`. Focused validation passed all 18 `REQ-KMS-ENCRYPTION-004` scenarios and 180 steps; canonical `REQ-KMS-ENCRYPTION-002` passed 1/1; the allocation-sensitive gate passed ten consecutive reruns; and the full KMS reactor passed 65 JavaSpec examples and 634 Surefire tests with zero failures or errors. Coverage included 52/52 lines and 10/10 branches for [`DecryptContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/encryption/DecryptContentUseCase.java), including 14/14 lines and 4/4 branches for bounded `Request` capture; no complete branch-coverage claim is made for the envelope parser or JCA adapter. Source and bytecode review confirmed normal gate ordering; checked parsing before provider invocation; the code-only exception's null message and cause, disabled stack trace and suppression, and lack of diagnostic detail; equivalent collapse of provider authentication failures; no plaintext release; the distinct operational audit-commit failure; lifecycle-lease continuity; and unchanged MAGNONCE state. This evidence does not establish constant-time behavior, production ingress bounds, `REQ-KMS-ENCRYPTION-006` or `007`, `REQ-KMS-KEY-LIFECYCLE-008`, valid-envelope anti-replay, or any broader deployment, assurance, or erasure claim.

The `REQ-KMS-ENCRYPTION-005` evidence is bounded to the one-process, one-host, owner-only qualified Linux/local POSIX MAGNONCE authority. The implementation invokes libc `renameat2(RENAME_NOREPLACE)` through JNA 5.19.1, binds the exact native provider and mount identity to an externally governed attestation, performs constant-work bounded recovery and only positively classified stale-source retries, and coordinates MAGNONCE lifecycle closure/drain. These results do not promote the ADR lifecycle beyond `Accepted` and do not establish production readiness or deployment.

The implementation-informed `REQ-KMS-ENCRYPTION-006` evidence was checked on 2026-07-19 through focused RED commit `0ffc79b0ee70bfd3aa0485a84b1e6e37760ae8f7`, GREEN commit `9d6c9117fc59921cce066fd4673aa1d727e2bbfd`, and status-only promotion `832c76049f101665fbed036d8354140d440052a4`. The current requirement, [`KmsNonceExhaustionCucumberTest`](../../trust-engine-kms-acceptance-tests/src/test/java/com/magrathea/trustengine/nonceexhaustion006/KmsNonceExhaustionCucumberTest.java), its real restricted-local composition, and the production adapter change were re-read at status HEAD `832c760`; independent semantic/security review and independent coverage review each returned `PASS`. This evidence refresh describes implementation and validation under the already accepted decision; it does not alter or re-accept that decision.

The validated case begins with one canonical, checksum-valid terminal MAGNONCE authority at `CLOSED(4294967296)`, rather than executing `2^32` reservations or retaining reservation history. After normal `ENCRYPT` admission, terminal classification returns exactly `ENCRYPTION_NONCE_EXHAUSTED` before fresh UUID/successor allocation, authority write, rename, directory fsync, encryption-provider entry, terminal encryption audit, or output release. The authority remains byte-for-byte unchanged and closed, and custody handle, raw AES key, fixed field, intrinsic usages, and `ENABLED` lifecycle remain unchanged; there is no wrap, reset, reopen, copy, replacement fixed field, disablement, or destruction. `CLOSED(n)` below terminal remains lifecycle closure and returns allocation failure, while malformed, checksum-invalid, binding-invalid, ambiguous, or otherwise invalid evidence also remains `ENCRYPTION_NONCE_ALLOCATION_FAILURE` rather than exhaustion.

The same case then decrypts a historically valid same-key MAGRAEAD envelope with that same `ENABLED`, intrinsic `ENCRYPT`/`DECRYPT` key through actual authorization, lifecycle lease, committed schema-3 raw-AES custody, configured policy, infrastructure JCA authentication, durable `KEY_USED_FOR_DECRYPT`, and plaintext release. `DECRYPT` neither reads nor mutates MAGNONCE. This is evidence for the one canonical terminal fixture and same-key historical-envelope composition only: it establishes no actual `2^32`-iteration execution, stored transition or reservation history, hostile rollback/root protection, shared or distributed allocation, multi-host operation, production readiness or deployment, HSM or FIPS validation, assurance or compliance, `REQ-KMS-ENCRYPTION-007`, or `REQ-KMS-KEY-LIFECYCLE-008`.

The `REQ-KMS-ENCRYPTION-007` evidence was checked on 2026-07-20 through focused RED commit `f53f14799222a6861c4c0311cdd85f1374a0f1df`, GREEN validation commits `f34d60eaa97946852e20d9c091d19213c4d64cc6` and `e939cd316ebbdf6d4b8055f3467eeca4f45c93a1`, test-only runner-isolation fix `43282ab39dfab4193c1af084f520e43af7aed6d1`, and status-only promotion `76c534459c9b64439860faa2e993477f0999b85c`. RED failed all seven selected cases as intended. The GREEN restricted-local composition passed all 7/7 selected scenarios and 84/84 steps; default KMS acceptance reported 673 tests with zero failures or errors, 258 executed selectors, and 415 skipped selectors; and the full nine-module reactor passed. Independent semantic/security review and independent coverage review each returned `PASS`.

The test-only `43282ab` change addresses a pre-existing Cucumber singleton isolation regression rather than AES production behavior. A fresh archive of `e939cd3` exposed runner-order leakage in the custody-first lifecycle subset (`expected: <1> but was: <4>` at `KmsKeyLifecycleSteps.java:436`); resetting that recording audit fixture before every scenario restored isolation. No production behavior was changed by that fix.

The seven validated terminal rows compose the real restricted-local admission, custody, MAGNONCE where applicable, JCA provider, and key-audit outbox boundaries. A successful encryption releases its envelope only after durable canonical frame-v4 `KEY_USED_FOR_ENCRYPT`; a successful authenticated decryption releases plaintext only after durable canonical frame-v4 `KEY_USED_FOR_DECRYPT`. Definite or force-uncertain terminal-audit failure withholds the current invocation's output; the exact definite caller outcomes are `ENCRYPTION_AUDIT_COMMIT_FAILURE` and `DECRYPTION_AUDIT_COMMIT_FAILURE`, and an encryption reservation already made remains burned. A complete frame may be visible after reopen in the force-uncertain case, but the invocation still releases no envelope or plaintext.

The same evidence validates byte-for-byte preservation of the format-1 8-byte outbox header and canonical frame versions 1 through 3. Frame version 4 adds the matching key-use event type and `ENCRYPT`/`DECRYPT` operation and has exactly six payload fields: handle, caller, operation, scheme, outcome, and timestamp. The validated frame contains no secret key or other cryptographic payload, provider detail, transport identifier, AEAD operation or replay identity, or `PolicyEvaluationId`. Retrying `ENCRYPT` after response loss and repeating `DECRYPT` with the same valid envelope are fresh admission, provider-work, and terminal-audit executions. They provide no exact successful-result replay or operation idempotency, and successful decryption neither consumes the envelope nor establishes KMS-level anti-replay.

The `REQ-KMS-KEY-LIFECYCLE-008` executable evidence was checked on 2026-07-20 through focused RED commit `1fb43108e9107279064c392cd65e53a402dfef46`, GREEN commit `c10c404da0692a1fc94e04a74e3fa750ad82a285`, and status-only promotion `b98b824134fff2f1cb3b81c7f0331eb19e8eba96`. RED selected the unchanged canonical scenario and failed on ten undefined lifecycle steps. GREEN added the focused runner composition in [`AesLifecycleBoundariesScenarioDriver`](../../trust-engine-kms-acceptance-tests/src/test/java/com/magrathea/trustengine/lifecycle008/AesLifecycleBoundariesScenarioDriver.java) and its thin [`KmsAesLifecycleBoundariesSteps`](../../trust-engine-kms-acceptance-tests/src/test/java/com/magrathea/trustengine/lifecycle008/KmsAesLifecycleBoundariesSteps.java); the promotion changed only the requirement status to `@implemented-and-validated`. This evidence refresh does not alter the ADR's accepted lifecycle history.

The real restricted-local composition uses four separate exact 32-byte schema-3 `RAW_AES_256` custody objects and actual JCA MAGRAEAD v1 envelopes. It validates `DISABLED` denial for both operations before provider entry; durable MAGNONCE closure, `DESTROYING`, and drain of an earlier admitted decrypt; unlink of the matching custody-object path, identity, digest, and exact bytes followed by custody-directory fsync before the tombstone; a secret-free schema-3 terminal frame and restart-persistent permanent `KeyHandle` reservation; same-process and restarted rejection of a retained historical envelope before JCA entry; and canonical `CLOSED(4294967296)` refusal of `ENCRYPT` while real same-key historical `DECRYPT` succeeds and leaves the MAGNONCE authority byte-for-byte unchanged.

Independent semantic/security review at exact GREEN `c10c404` returned `PASS`. The focused scenario passed three repeated runs at one scenario and 11 steps each; lifecycle `REQ-KMS-KEY-LIFECYCLE-001`, `002`, and `004` through `007` passed six scenarios and 94 steps; and full KMS acceptance passed 673 tests, comprising 258 scenarios and 4,838 steps, with zero failures or errors. Independent Java 21 coverage review also returned `PASS`: `mvn -Pcoverage -Dtest=KmsAesLifecycleBoundariesSelectedScenario -Dsurefire.failIfNoSpecifiedTests=false clean verify` passed the focused scenario and produced aggregate cross-module JaCoCo evidence; full `mvn -Pcoverage clean verify` passed 65 KMS JavaSpec examples, all 258 KMS Cucumber scenarios and 4,838 steps, and all X.509 validation. Aggregate coverage was 7,909/8,999 lines (87.89%) and 2,784/4,033 branches (69.03%).

This lifecycle evidence establishes only the one promoted restricted-local case. It does not establish production readiness or deployment; any backup, restore, escrow, independently governed secret-key copy, or managed-copy disposition; physical erasure or memory-forensic zeroization; HSM backing or FIPS validation; assurance, regulatory conformity, or compliance; protection against hostile rollback, hostile root, snapshot or clone restoration, NFS, or shared storage; distributed, shared, multi-process, or multi-host operation; or deployed end-to-end behavior.

The generation lifecycle evidence supports restricted-local AES-256 generation and ordered durable admission only. The custody evidence is bounded to restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only. The policy evidence supports only ordered AES authorization, committed-metadata lifecycle and intrinsic-usage gates, exact configured-denial reconciliation, one pinned configured-policy evaluation, durable restricted-local configured-denial release, and typed void provider-entry handoff. The `REQ-KMS-ENCRYPTION-001` evidence supports the real bounded restricted-local encryption path stated above. The `REQ-KMS-ENCRYPTION-002` evidence supports only authenticated all-or-nothing decryption of one valid canonical MAGRAEAD v1 envelope under the exact restricted-local boundaries stated above. The `REQ-KMS-ENCRYPTION-003` evidence supports only ordered intrinsic `ENCRYPT` and `DECRYPT` usage denial after authorization and recovered `ENABLED` lifecycle, with the configured-policy, MAGNONCE, and provider boundaries untouched. The `REQ-KMS-ENCRYPTION-004` evidence supports only its 18 post-gate uniform failure-collapse cases, bounded request capture and parsing, no-plaintext result, distinct audit-commit failure, and unchanged MAGNONCE state. The nonce-allocation evidence supports the separately bounded `REQ-KMS-ENCRYPTION-005`; the terminal-exhaustion evidence supports only the canonical `CLOSED(4294967296)` classification and continued same-key eligible decryption stated for `REQ-KMS-ENCRYPTION-006`; and the lifecycle-composition evidence supports only the single promoted `REQ-KMS-KEY-LIFECYCLE-008` case stated above. Together these checks complete the ADR's 11-declaration / 97-expanded-case executable inventory without establishing an actual `2^32`-reservation loop or stored history; constant-time behavior or production ingress bounds; AEAD operation idempotency, exact result replay, envelope consumption, or valid-envelope anti-replay; API authentication; production readiness or deployment; encrypted or production custody; backup, restore, escrow, or independently governed secret-key-copy handling; WORM or external audit archive; HSM backing; FIPS validation; assurance, regulatory conformity, or compliance; hostile-root or hostile-rollback protection; snapshot or clone restoration safety; NFS or shared-storage protection; distributed, shared, multi-process, or multi-host operation; migration capability; memory-forensic zeroization or physical erasure; or deployed end-to-end behavior.

### Current status reconciliation (checked 2026-08-09)

Under baseline `BL-P0-SEMANTIC-20260808-001`, feature patch SHA-256 `f1c038d08913686a522017ebf8233fe9e23626a451ac0fb35dcbbbd6152ab313` yields 18 feature files, 167 unique requirement declarations, 177 scenario definitions, and 426 pickles. Declaration statuses are 78 `@implemented-and-validated`, 67 `@partial`, 8 `@not-implemented`, and 14 `@placeholder`; expanded-case statuses are 268, 136, 8, and 14 respectively. Within this ADR, the current split is 6 declarations / 50 expanded cases `@partial` and 5 declarations / 47 expanded cases `@implemented-and-validated`.

Clean semantic evidence remains separate from that compliance status. The post-tag Java 21 full Maven `test` run passed all 22 reactor modules: KMS reported 679 tests, 0 failures, 0 errors, and 418 skipped; X.509 reported 138 tests, 0 failures, 0 errors, and 46 skipped; web reported 3/3 passing. The log is `<tmp>/magrathea-pki-gherkin-status-postchange-jdk21-mvn-test.log`, SHA-256 `eeb20704dd3d8cc9854f18eaa8044baa232519ccb8ca14f2591655e08d033247`. This green run does not satisfy the serialization-delegation gate or promote P0, serialization/compliance, production, WORM, or assurance status.

## Related Requirements

Historical promotion record: requirement update commit `14e1ee6` removed the stale `@needs-review` tags from the AES requirements below. Promotion commit `09a5960` changed `REQ-KMS-PLAINTEXT-CUSTODY-017` from `@not-implemented` to `@implemented-and-validated`; promotion commit `dde33d7` likewise promoted `REQ-KMS-KEY-POLICY-006`; status promotion `6daf202` promoted only `REQ-KMS-ENCRYPTION-005` after implementation HEAD `8e2989b`; status promotion `3a3d421` promoted only `REQ-KMS-ENCRYPTION-003` after implementation HEAD `f9a9846`; status commit `01558cd` promoted only `REQ-KMS-ENCRYPTION-001` after final implementation and hardening commit `d87af31`; status commit `a29eccf` promoted only `REQ-KMS-ENCRYPTION-002` after RED `6c04509`, GREEN `229ba72`, and durable coverage commit `87046ac`; status commit `9c439392` promoted only `REQ-KMS-ENCRYPTION-004` after RED `50f0595`, initial GREEN `9005ef5`, corrective RED `0c6e803`, and bounded-capture correction `ec897488`; status commit `832c760` promoted only `REQ-KMS-ENCRYPTION-006` after RED `0ffc79b` and GREEN `9d6c911`; status commit `76c5344` promoted only `REQ-KMS-ENCRYPTION-007` after RED `f53f147`, GREEN validation `f34d60e` and `e939cd3`, and the test-only isolation fix `43282ab`; and status commit `b98b824` promoted only `REQ-KMS-KEY-LIFECYCLE-008` after focused RED `1fb4310` and GREEN `c10c404`. At repository HEAD `b98b824134fff2f1cb3b81c7f0331eb19e8eba96`, the then-current overall inventory was 79 declarations / 291 expanded cases `@implemented-and-validated`, 20 / 67 `@not-implemented`, and 12 / 12 `@placeholder`; the KMS inventory was 59 / 256 `@implemented-and-validated`, zero `@not-implemented`, and 3 / 3 `@placeholder`. At that snapshot, the ADR 0013 inventory was 11 declarations / 97 expanded cases, all `@implemented-and-validated`.

* [`REQ-KMS-KEY-LIFECYCLE-002`](../../features/kms/key-lifecycle.feature) — restricted-local AES-256 generation and ordered durable admission only; `@partial` (one declaration and one expanded case). Within that bounded generation contract, the fixed field and initial counter are bound; the separate custody publication/recovery assertion below remains necessary.
* [`REQ-KMS-KEY-LIFECYCLE-008`](../../features/kms/key-lifecycle.feature) — restricted-local AES disablement, durable destruction, secret-free restart-persistent terminal tombstone, historical-envelope denial, and nonce-exhaustion boundaries; `@partial` (one declaration and one expanded case). Separate exact 32-byte `RAW_AES_256` custody objects and actual MAGRAEAD v1 envelopes validate pre-provider `DISABLED` denial for both operations; durable `DESTROYING` closure and earlier-admission drain; exact custody-object unlink plus containing-directory fsync before `DESTROYED`; permanent `KeyHandle` reservation after restart; rejection of a retained historical-envelope copy before restarted JCA; and `ENCRYPT`-only terminal nonce exhaustion with real eligible historical `DECRYPT` and byte-unchanged Nonce Authority v1 state.
* [`REQ-KMS-PLAINTEXT-CUSTODY-017`](../../features/kms/restricted-plaintext-custody.feature) — restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only; `@implemented-and-validated` (one declaration and 18 expanded cases). Its executable cases assert that every admitted live AES schema-3 record durably stores and binds the exact eight-byte `fixedField` and `initialNextCounter = 0`; that custody evidence alone does not establish allocation or an encryption operation, while the separate allocation evidence is bounded to `REQ-KMS-ENCRYPTION-005`.
* [`REQ-KMS-KEY-POLICY-006`](../../features/kms/key-policy.feature) — ordered AES policy admission only: authorization; exact committed-handle metadata recovery; lifecycle and operation-specific intrinsic usage; exact configured-denial reconciliation; one pinned configured-policy snapshot; real restricted-local durable configured-denial release; and typed void provider-entry handoff on allowance; `@implemented-and-validated` (one declaration and eight expanded cases). It provides no cryptographic operation or result.
* [`REQ-KMS-ENCRYPTION-001`](../../features/kms/key-encryption.feature) — real restricted-local AES-256-GCM encryption for plaintext `0..1,048,576` through ordered admission under one lifecycle lease, durable Nonce Authority v1 reservation, descriptor-bound schema-3 raw-AES custody, infrastructure-only JCA, exact canonical AAD, detached tag and MAGRAEAD v1 construction, and forced canonical local key-audit frame v4 before release; `@partial` (one declaration and three expanded cases). Oversized input rejects before effects; malformed or failed provider and audit paths withhold output; and burned reservations remain burned.
* [`REQ-KMS-ENCRYPTION-002`](../../features/kms/key-encryption.feature) — authenticated all-or-nothing decryption of a valid canonical MAGRAEAD v1 AES-256-GCM envelope; `@implemented-and-validated` (one declaration and one expanded case). The exact embedded/requested handle and canonical AAD are bound; provisional plaintext remains internal until complete `doFinal` authentication; one lifecycle/admission lease spans descriptor-bound committed schema-3 `RAW_AES_256` custody, admission, authentication, forced canonical local `KEY_USED_FOR_DECRYPT` frame-v4 audit, and release; and Nonce Authority v1 remains unchanged. By itself this valid-envelope case does not establish the separately validated `REQ-KMS-ENCRYPTION-004` error collapse, the complete `REQ-KMS-ENCRYPTION-007` audit matrix, or any broader nonclaim stated above.
* [`REQ-KMS-ENCRYPTION-003`](../../features/kms/key-encryption.feature) — ordered intrinsic AES operation-usage denial for `ENCRYPT` and `DECRYPT` through the real admission use case; `@implemented-and-validated` (one declaration and two expanded cases). Authorization and recovered `ENABLED` lifecycle precede the intrinsic check; the opposite usage does not grant the requested usage; typed `KEY_USAGE_DENIED` leaves configured-policy snapshot access and denial audit, Nonce Authority v1 reservation, and AES provider entry untouched.
* [`REQ-KMS-ENCRYPTION-004`](../../features/kms/key-encryption.feature) — uniform post-gate `DECRYPTION_FAILED`; `@implemented-and-validated` (one declaration and 18 expanded cases). After normal authorization, lifecycle, intrinsic `DECRYPT`, and configured `DECRYPT` policy gates, all covered attacker-controlled MAGRAEAD framing, exact-handle binding, wrong-key/nonce/ciphertext/tag, and provider-authentication failures produce only code `DECRYPTION_FAILED`, with null message and cause, disabled stack trace and suppression, no diagnostic, and no plaintext. Malformed inputs fail before provider invocation; oversized submitted arrays are not cloned or retained; bounded input is defensively copied once for execution and checked parsing validates lengths and totals before unsafe use. Decryption leaves Nonce Authority v1 unchanged, and operational `DECRYPTION_AUDIT_COMMIT_FAILURE` remains distinct. This does not claim constant-time behavior, production ingress bounds, valid-envelope anti-replay, or any broader nonclaim stated above.
* [`REQ-KMS-ENCRYPTION-005`](../../features/kms/key-encryption.feature) — bounded durable nonce reservation, concurrency, recovery, and Nonce Authority v1 lifecycle closure/drain coordination; `@partial` (one declaration and 37 expanded cases). The validated boundary uses the exact Nonce Authority v1 directory, immutable authority bytes, checksummed filename state, libc `renameat2(RENAME_NOREPLACE)` through JNA 5.19.1, containing-directory fsync, exact runtime identity and external-attestation binding, constant-work recovery, positively classified stale-source retry, and fail-closed outcomes. It does not implement `REQ-KMS-KEY-LIFECYCLE-008`, an AES-GCM cryptographic operation, or a successful result.
* [`REQ-KMS-ENCRYPTION-006`](../../features/kms/key-encryption.feature) — permanent terminal exhaustion with continued eligible decryption; `@partial` (one declaration and one expanded case). A canonical checksum-valid `CLOSED(4294967296)` authority returns exactly `ENCRYPTION_NONCE_EXHAUSTED` before UUID/successor allocation, write, rename, fsync, encryption-provider entry, terminal encryption audit, or output release, without wrap, reset, reopen, fixed-field replacement, key copy, or key/lifecycle mutation. `CLOSED` below terminal and invalid evidence remain allocation failure. The same `ENABLED`, dual-usage key still decrypts one historically valid same-key MAGRAEAD envelope through actual admission, custody, JCA authentication, terminal decryption audit, and release without Nonce Authority v1 access or mutation. The case does not execute `2^32` reservations or retain reservation history.
* [`REQ-KMS-ENCRYPTION-007`](../../features/kms/key-encryption.feature) — full terminal key-use audit matrix, retry, and replay boundaries; `@partial` (one declaration and seven expanded cases). Restricted-local composition validates durable canonical frame-v4 `KEY_USED_FOR_ENCRYPT` or `KEY_USED_FOR_DECRYPT` before successful output release; exact `ENCRYPTION_AUDIT_COMMIT_FAILURE` and `DECRYPTION_AUDIT_COMMIT_FAILURE` with output withholding; retained nonce burn after encryption audit failure; output withholding for a force-uncertain invocation; byte-preserved format-1 8-byte header and canonical frame versions 1 through 3; and a frame-v4 key-use event with matching type and operation and exactly six payload fields. Encryption response-loss retry and repeated valid-envelope decryption are fresh admissions, provider work, and terminal audits, with no exact replay, operation idempotency, envelope consumption, or valid-envelope anti-replay.
* [`REQ-KMS-KEY-LIFECYCLE-003`](../../features/kms/key-lifecycle.feature) — RSA import; a separate `@placeholder` with `@needs-adr`, not part of AES-GCM scope.

The linked Gherkin statuses identify current requirement state; the validation evidence above applies to `REQ-KMS-KEY-LIFECYCLE-002` and `008`, `REQ-KMS-PLAINTEXT-CUSTODY-017`, `REQ-KMS-KEY-POLICY-006`, and `REQ-KMS-ENCRYPTION-001` through `007`, each only at its stated boundary. `REQ-KMS-KEY-LIFECYCLE-002`, `008`, and `REQ-KMS-ENCRYPTION-001`, `005`, `006`, `007` are currently `@partial` (6 declarations / 50 expanded cases) because Nonce Authority v1 and the affected manual serialization sites remain noncompliant; `REQ-KMS-PLAINTEXT-CUSTODY-017`, `REQ-KMS-KEY-POLICY-006`, and `REQ-KMS-ENCRYPTION-002`, `003`, `004` remain `@implemented-and-validated` (5 declarations / 47 expanded cases). This reconciliation does not broaden any boundary or nonclaim recorded above.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md) — restricts plaintext custody to explicit development/bootstrap use and separates provider compatibility from assurance.
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md) — supplies the versioned, checksummed recovery-index boundary that must evolve to typed secret material without reinterpreting legacy asymmetric records.
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md) — defines `PENDING_AUDIT → KEY_CREATED → ENABLED → response` and the restricted local audit limitations.
* [ADR 0010 — Establish terminal provider-neutral KMS key destruction](0010-establish-terminal-provider-neutral-kms-key-destruction.md) — defines admission closure, draining, provider-scoped logical destruction, terminal tombstones, and assurance nonclaims.
* [ADR 0011 — Establish durable audited KMS content signing and exact result replay](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md) — provides the exact-result replay model explicitly deferred for AEAD operations here.
* [ADR 0012 — Enforce provider-neutral configured key policy with durable denial audit](0012-enforce-provider-neutral-configured-key-policy-with-durable-denial-audit.md) — defines intrinsic-versus-configured policy, strict gate ordering, stable denial outcomes, and durable denial evidence composed by this decision.
