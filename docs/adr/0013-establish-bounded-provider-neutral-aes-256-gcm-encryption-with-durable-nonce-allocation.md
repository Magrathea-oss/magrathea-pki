# ADR 0013 — Establish bounded provider-neutral AES-256-GCM encryption with durable nonce allocation

## Status

Accepted.

Accepted on 2026-07-17. The user explicitly answered “yes” to accepting ADR 0013 and all selections listed in [Human Decisions and Deferred Work](#human-decisions-and-deferred-work). That confirmation establishes this ADR's decision lifecycle status; it does not establish implementation, validation, deployment, HSM, FIPS, assurance, or compliance.

## Context

KMS needs a bounded symmetric-encryption contract without exposing Java Cryptography Architecture (JCA), PKCS #11, or custody-provider vocabulary to consumers. Current executable requirements implement and validate three restricted-local slices: AES-256 generation with ordered durable admission; restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only; and ordered AES policy admission through a typed provider-entry handoff. They do not yet provide the AES-GCM encryption/decryption contract or a nonce allocator:

* [`REQ-KMS-KEY-LIFECYCLE-002`](../../features/kms/key-lifecycle.feature) is currently `@implemented-and-validated` and covers restricted-local AES-256 generation and ordered durable admission only. [`REQ-KMS-KEY-LIFECYCLE-008`](../../features/kms/key-lifecycle.feature) remains `@not-implemented`.
* [`REQ-KMS-PLAINTEXT-CUSTODY-017`](../../features/kms/restricted-plaintext-custody.feature) is currently `@implemented-and-validated`. Its exact boundary is restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only.
* [`REQ-KMS-KEY-POLICY-006`](../../features/kms/key-policy.feature) is currently `@implemented-and-validated`. Its exact boundary is ordered authorization, committed-key metadata/lifecycle and intrinsic-usage gates, configured-policy evaluation and durable configured-denial handling, followed only on allowance by a typed void provider-entry handoff.
* [`REQ-KMS-ENCRYPTION-001` through `007`](../../features/kms/key-encryption.feature) are currently `@not-implemented`. They specify the bounded envelope, authenticated additional data (AAD), nonce allocation, limits, durable success evidence, concurrency, crash recovery, exhaustion, retry, replay nonclaims, and uniform authenticated-decryption failure semantics established here.
* [ADR 0012](0012-enforce-provider-neutral-configured-key-policy-with-durable-denial-audit.md) defines the provider-neutral configured-policy vocabulary and restricted-local durable denial semantics reused by the AES policy-admission slice. This composition does not establish encryption or decryption execution.

Across the 11 declarations and 77 expanded cases linked to this ADR, three declarations and 27 expanded cases are `@implemented-and-validated`; the other eight declarations and 50 expanded cases remain `@not-implemented`. The implemented slices establish no JCA `Cipher`, encryption or decryption result, nonce or MAGNONCE allocator, MAGRAEAD envelope, AAD, ciphertext, tag, plaintext, terminal key-use audit, AEAD operation idempotency or successful-result replay, production provider wiring or readiness, authentication, HSM backing, migration capability, rollback protection, deployed end-to-end behavior, deployment, physical erasure, assurance, regulatory conformity, or compliance claim. In particular, no `REQ-KMS-ENCRYPTION-*` requirement is implemented.

Existing generated-key and restricted-custody contracts assume asymmetric material: a generated result has SubjectPublicKeyInfo (SPKI), and a custody object is PKCS #8 with a corresponding public key in the recovery index. Raw AES key material is neither SPKI nor PKCS #8. Nullable or empty SPKI and silent reinterpretation of an old asymmetric record would make that distinction ambiguous.

AES-GCM security requires nonce uniqueness for every encryption under one key. A random nonce alone does not provide a bounded crash, restart, and cooperating-process uniqueness argument. Persisting a counter after provider invocation permits reuse after a crash. A caller-supplied nonce moves a catastrophic invariant outside the KMS boundary.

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

### Durable 96-bit nonce allocation and MAGNONCE v1 journal

Every nonce has this exact deterministic shape:

```text
nonce = generated fixedField[64 bits] || unsigned big-endian counter[32 bits]
```

The 64-bit `fixedField` is generated with the key, identifies that key's single restricted-local encryption context, and is durably stored in its schema-3 custody record. The unsigned counter starts at zero. There are exactly `2^32` hard reservations per key. `nextCounter == 2^32` is permanent exhaustion: it cannot wrap, reset, or reserve another nonce.

Each key has one journal with the exact filename:

```text
nonce-<lowercase-hex-SHA-256(exact KeyHandle UTF-8 bytes)>.v1
```

Hashing the handle avoids placing a handle of up to 255 bytes directly in a filename. The header independently binds the exact handle, so filename collision or substitution fails closed. All journal integers are unsigned network byte order.

The exact MAGNONCE v1 header is:

```text
magic[8]                   = ASCII "MAGNONCE"
formatVersion u16          = 1
headerLength u16           = 70 + keyHandleLength
flags u32                  = 0
recordLength u16           = 96
checksumAlgorithmId u8     = 1  // SHA-256
hashChainAlgorithmId u8    = 1  // SHA-256
keyHandleLength u16        = 1..255
fixedField[8]
initialHighWater u64       = 0
keyHandle[keyHandleLength] = exact strict UTF-8 bytes
headerChecksum[32]
```

The checksum is domain-separated and covers every preceding header byte exactly as stored:

```text
headerChecksum =
  SHA-256(ASCII "MAGNONCE-HDR-V1" || all preceding header bytes)
```

The maximum header length is exactly `325` bytes. Before the allocator becomes available, the exact handle and fixed field in this complete, checksum-valid header must equal those in the schema-3 custody record. The header's `keyHandleLength` enforces the non-empty `1..255` `KeyHandle` range.

Every high-water transition is this exact 96-byte record:

```text
recordVersion u8         = 1
recordType u8            = 1  // HIGH_WATER_TRANSITION
flags u16                = 0
recordLength u16         = 96
reserved u16             = 0
sequence u64
fromHighWater u64
toHighWater u64
previousChecksum[32]
recordChecksum[32]
```

The record checksum is also domain-separated:

```text
recordChecksum =
  SHA-256(ASCII "MAGNONCE-REC-V1" || first 64 record bytes)
```

The first 64 record bytes end with `previousChecksum`; `recordChecksum` itself is excluded. For record `i`, the exact chain and transition rules are:

```text
sequence         = previous high-water + 1
fromHighWater    = previous high-water
toHighWater      = fromHighWater + 1
previousChecksum = headerChecksum for the first record,
                   prior recordChecksum otherwise
```

The valid ranges are:

```text
fromHighWater:    0 .. 2^32 - 1
toHighWater:      1 .. 2^32
sequence:         1 .. 2^32
selected counter: fromHighWater
```

Therefore the exact maximum file size is:

```text
325 + 96 × 2^32 = 412,316,860,741 bytes
```

For each encryption, the application and restricted-local allocator perform this order:

1. Enforce input bounds, authorization, lifecycle eligibility, intrinsic `ENCRYPT`, and configured `ENCRYPT` policy admission.
2. Acquire the in-process JVM mutex and the exclusive cooperating-process nonce-journal lock.
3. Under both locks, revalidate lifecycle eligibility and perform a strict full parse. Before using an attacker-controlled length, require the complete header and validate its exact magic, version, computed header length, zero flags, record length, algorithm IDs, handle-length range, canonical handle bytes, fixed-field and custody binding, zero initial high-water, and checksum. Require a file size at least `headerLength`, no larger than `412,316,860,741`, and `(fileSize - headerLength) % 96 == 0`; then validate every complete record in order, including version, type, flags, reserved field, declared length, ranges, transition, sequence, previous checksum, and record checksum.
4. At the first invalid field or record, reject the entire allocator without exposing an earlier partial inventory, scanning beyond the failure, repairing it, or selecting a counter.
5. Re-force the fully validated unchanged file before admitting another reservation.
6. If the recovered high-water is `2^32`, return `ENCRYPTION_NONCE_EXHAUSTED` without provider invocation.
7. Select `counter = fromHighWater`, append exactly one complete 96-byte transition to `fromHighWater + 1`, and call `FileChannel.force(true)`.
8. Only after `force(true)` returns successfully, construct the nonce and permit provider invocation.
9. Release the allocator lock only when the admitted operation's lifecycle and coordination rules permit it.

A failed append or force acknowledgement returns `ENCRYPTION_NONCE_ALLOCATION_FAILURE` and permits no provider call. Recovery classifies the physical bytes exactly:

* **A complete valid force-uncertain record survives:** the failed invocation still returns `ENCRYPTION_NONCE_ALLOCATION_FAILURE` with no provider entry and no envelope. On reopen, validate and re-force the complete unchanged file. Only after that re-force succeeds is its `toHighWater` recovered; the selected counter remains burned.
* **Zero bytes of the attempted record survive:** the prior high-water remains valid because provider entry did not occur. The unchanged valid file is still subject to the required re-force before a later reservation.
* **A nonzero partial 96-byte suffix survives:** the allocator is permanently unavailable. Preserve the suffix; do not truncate, replace, move to a sibling slot, repair, or continue. This nonce-journal rule is intentionally stricter than, and does not alter, ADR 0008's historical handling of a trailing torn custody-index append.
* **A complete record has a bad checksum or unsupported version, or violates type, flags, reserved-field, length, range, transition, sequence, gap, fork, or checksum-chain rules:** the allocator is permanently unavailable. Preserve the file and do not scan beyond the first invalid record.
* **A valid record reaches `toHighWater == 2^32`:** the allocator is permanently exhausted, not corrupt.

`ENCRYPTION_NONCE_ALLOCATION_FAILURE` is the sole caller-visible code for every non-exhaustion lock, I/O, append, force, parse, binding, size, or integrity unavailability. Detailed journal diagnostics remain internal. `ENCRYPTION_NONCE_EXHAUSTED` remains the distinct exhaustion code.

The JVM mutex prevents overlapping threads from relying on file-lock behavior as a thread mutex. The exclusive process lock prevents cooperating local processes from selecting the same counter. Exactly one nonce-allocation authority may be active for a key and allocator state. This is not a distributed allocation protocol.

The SHA-256 checksums and previous-checksum chain detect ordinary corruption, gaps, and forks. They are not a MAC, do not authenticate a privileged writer, and cannot detect privileged exact-prefix rollback. Copying the key and allocator state into another active authority, restoring an old VM or filesystem snapshot, or performing privileged coordinated rollback can reuse a nonce and violate GCM security. No rollback-resistance claim is made; those threats remain explicitly deferred.

Counter exhaustion blocks only new `ENCRYPT`. It does not disable the key, destroy it, reset its counter, or block historical `DECRYPT` while lifecycle and policy still permit decryption.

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

The implemented `REQ-KMS-KEY-POLICY-006` boundary stops at policy admission and typed provider entry. `PolicyEnforcedAesOperationAdmissionUseCase` authorizes the requested operation, recovers committed custody metadata for the requested handle, rejects a recovered-handle mismatch, checks `KeyLifecycleState.permitsCryptographicUse()`, and then checks the operation-specific `KeyMetadata.permitsEncryption()` or `permitsDecryption()` intrinsic gate. An intrinsic denial performs no configured-denial replay lookup, snapshot read, denial commit, or provider entry. After the intrinsic gate, the use case first reconciles an exact committed configured denial; absent a replay, it reads and evaluates exactly one pinned active `PolicySnapshot`. No-match and explicit-deny decisions use the real restricted-local denial outbox: the event force and matching commit-marker force precede release of `KEY_POLICY_DENIED`, while exact denial replay preserves the canonical durable bytes and performs no new snapshot read, commit, or provider entry.

Allowance reaches only the matching void `AesProviderEntryPort.enterEncrypt(KeyHandle, KmsEncryptionScheme)` or `enterDecrypt(KeyHandle, KmsEncryptionScheme)` method. The acceptance boundary instruments that call; it has no production provider implementation, cryptographic input, or return value. This evidence establishes no JCA `Cipher`; encryption/decryption result; nonce or MAGNONCE behavior; MAGRAEAD, AAD, ciphertext, tag, or plaintext behavior; terminal key-use audit; operation idempotency or successful-result replay; production provider wiring or readiness; authentication; HSM support; or compliance. Those behaviors remain outside `REQ-KMS-KEY-POLICY-006`, and no `REQ-KMS-ENCRYPTION-*` implementation follows from provider-entry observation.

For decryption, the requested `KeyHandle` is subject to the normal authorization, lifecycle, intrinsic `DECRYPT`, and configured `DECRYPT` gates before any attacker-controlled envelope diagnostic is released. After those normal gates, every attacker-controlled framing, binding, and authentication failure returns exactly:

```text
DECRYPTION_FAILED
```

This uniform result includes malformed or oversized envelopes; unsupported version, scheme, or flags; embedded/requested `KeyHandle` mismatch; wrong key; altered AAD-bound header; altered nonce, ciphertext, or tag; truncation; trailing bytes; JCA `AEADBadTagException`; and equivalent provider authentication failures. The response does not reveal which condition occurred and exposes no provider exception, mechanism, native code, or diagnostic.

No plaintext byte may cross the provider/application release boundary until final tag verification succeeds. Any provisional output from a provider `update` call remains internal and is discarded unless `doFinal` authenticates the complete input. Failure returns no partial plaintext.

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

The key-audit outbox extends `RestrictedLocalKeyAuditOutboxAdapter`, not the signing-specific outbox. It preserves the existing 8-byte format-1 header and frame versions 1 through 3 byte-for-byte. Frame version `4` adds event types `KEY_USED_FOR_ENCRYPT` and `KEY_USED_FOR_DECRYPT`. A separate typed key-use event is required; nullable destruction fields must not be added to `KeyAuditEvent` for this purpose.

Each version-4 terminal key-use event **MUST** contain exactly these minimal payload fields:

```text
handle    = exact opaque KeyHandle
caller    = caller identity
operation = ENCRYPT or DECRYPT, matching the event type
scheme    = AES_256_GCM
outcome   = SUCCESS
timestamp = event timestamp
```

It contains no plaintext, ciphertext, envelope, nonce, tag, secret key, provider detail, exception, credential, transport identifier, AEAD operation identity, or replay identity. `KeyAuditOutboxFailure` is translated only at the encrypt/decrypt use-case boundary to the corresponding sanitized operation-specific failure code above. A force-uncertain terminal event may appear as a complete frame after reopen, but the current invocation still withholds all output: without AEAD operation identity or exact result replay, it neither rediscovers nor releases an envelope or plaintext.

A future secret-minimized `KEY_DECRYPTION_FAILED` may record only the same uniform outcome and no detailed failure reason; it is not required by this first slice.

This first slice provides no exact result replay or operation idempotency:

* retrying encryption is a new operation, consumes a new durable nonce reservation, and may return a different valid envelope;
* retrying decryption is a fresh admission and may decrypt the same valid envelope again;
* `PolicyEvaluationId` replays configured denials only and is not an AEAD operation identity; and
* successful GCM authentication does not prevent replay of a valid envelope.

ADR 0011-grade intent, exact-result storage, response-loss replay, and audited operation identity are deferred. KMS-level valid-envelope anti-replay is also deferred. It would require a separately defined message identity in AAD and durable replay state.

### Lifecycle, disablement, destruction, and tombstones

`PENDING_AUDIT`, `ENABLED`, and `DISABLED` semantics apply equally to AES keys. `DISABLED` blocks both new encryption and decryption. Nonce exhaustion blocks encryption only.

`DESTROYING` closes new AES operation admission and drains operations admitted before that boundary according to ADR 0010. Restricted-local destruction unlinks the exact 32-byte secret custody object and fsyncs its containing directory before `DESTROYED`. The terminal tombstone permanently reserves the opaque handle and may retain non-secret nonce-exhaustion metadata; it retains no secret key, plaintext, ciphertext, envelope, nonce, or tag.

Destroying an AES key makes every historical envelope permanently undecryptable unless an independently governed copy exists. This ADR defines no independently governed copy, backup, restore, escrow, or managed-copy process.

Filesystem unlink, directory fsync, JVM object release, and attempted byte-array overwrite do not establish physical erasure, memory zeroization, forensic irrecoverability, removal from journals/snapshots/backups, FIPS validation, HSM assurance, regulatory conformity, or compliance.

### Java 21 JCA and future PKCS #11 mappings

A future Java 21 encryption/decryption infrastructure mapping would remain internal:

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

Durable high-water advancement before provider entry prevents cooperating local threads and processes from reusing a committed counter across ordinary crashes and restart. It adds a force and serialized lock to every encryption. Failed or abandoned operations consume nonce capacity, and exhaustion is permanent after exactly `2^32` reservations.

Uniform post-gate `DECRYPTION_FAILED` and all-or-nothing plaintext release reduce oracle and unauthenticated-plaintext risks, at the cost of less detailed caller diagnostics. Internal operational telemetry must preserve the same secrecy boundary.

Terminal audit durability is part of successful output latency and availability. A response-loss retry can repeat a logical operation because exact terminal result replay and anti-replay are intentionally absent.

The decision remains restricted-local. Its nonce guarantee depends on one active allocator authority and cooperating locks; it does not survive hostile rollback or duplicated active state.

## Alternatives Considered

**Represent `AES_256_GCM` as the key algorithm.** Rejected because GCM is an operation scheme. Combining it with key material prevents independent per-operation scheme selection and leaks provider-mode concerns into key metadata.

**Use aggregate `ENCRYPT_DECRYPT` usage.** Rejected because it prevents least-privilege keys and independent configured-policy admission. `ENCRYPT` and `DECRYPT` remain separate at both intrinsic and policy layers.

**Use nullable or empty SPKI for generated secret keys.** Rejected because absence would be ambiguous and would weaken the asymmetric result contract. Sealed asymmetric and secret variants make the distinction exhaustive.

**Store raw AES bytes as PKCS #8 or reinterpret existing asymmetric records.** Rejected because raw AES material is not PKCS #8 and silent reinterpretation is unsafe. A versioned material kind preserves legacy asymmetric meaning and fails closed on ambiguity.

**Use a random 96-bit nonce without durable state.** Rejected because it provides no exact bounded uniqueness argument across crashes, restart, and concurrent cooperating processes.

**Accept caller-supplied nonces.** Rejected because catastrophic uniqueness responsibility would cross the KMS trust boundary and could not be enforced for all callers.

**Persist the counter after provider invocation.** Rejected because a crash after encryption and before the force could reuse the same nonce after restart.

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
- [x] `generated fixedField[64] || unsigned counter[32]`, the exact per-key MAGNONCE v1 header and chained 96-byte transitions, strict force/recovery failure classifications, one active authority, and exactly `2^32` hard reservations.
- [x] ADR 0012 gate ordering, uniform post-gate `DECRYPTION_FAILED`, and no partial plaintext.
- [x] Key-audit frame v4 terminal `KEY_USED_FOR_ENCRYPT` and `KEY_USED_FOR_DECRYPT` events, exact minimal key-use fields, operation-specific audit-commit failures, and output withholding without ADR 0011-grade operation identity, exact result replay, or idempotency.
- [x] No KMS-level valid-envelope anti-replay in version 1.
- [x] Restricted-local lifecycle, destruction, tombstone, rollback, and assurance boundaries stated in this ADR.

### Deferred work

The following are explicitly outside this decision and require separate requirements and, where architectural, separate ADRs:

* audited AEAD operation identity, intent, exact terminal-result storage, idempotent result lookup, and response-loss replay;
* KMS-level valid-envelope anti-replay and its message identity, AAD binding, replay-state retention, and lifecycle;
* distributed nonce allocation, cross-host allocation, multiple active authorities, allocator transfer, and active/standby failover;
* protection against hostile snapshot restore, privileged state mutation, key/allocator cloning, and coordinated rollback;
* encrypted software custody and its key hierarchy, recovery, migration, and destruction semantics;
* PKCS #11/HSM implementation, key provisioning/migration, device/session failure semantics, operational assurance, module validation, FIPS claims, regulatory conformity, and compliance evidence;
* external immutable/WORM audit delivery, anchoring, acknowledgement, retention, legal hold, export, and deletion policy; and
* production authentication, authorization, deployment, monitoring, backup, restore, escrow, managed-copy disposition, and incident response.

`REQ-KMS-KEY-LIFECYCLE-003` RSA import is a separate placeholder requiring its own ADR. It must decide RSA taxonomy and algorithm-policy acceptability, import formats and structural validation, authorization and stable operation identity, plaintext-ingestion and memory risks, `IMPORTED` metadata, software versus PKCS #11 import, sensitive/non-extractable attributes, audit, retry, crash, rejection, and destruction semantics. Its current Gherkin remains a separate `@placeholder` with `@needs-adr`; this ADR does not modify it or any other Gherkin.

## Evidence

Decision acceptance evidence: on 2026-07-17, the user explicitly answered “yes” to accepting ADR 0013 and all selections in the acceptance list. This establishes the `Accepted` lifecycle status only; it is not implementation or validation evidence.

The following is design source evidence for this accepted decision. Sources reviewed on 2026-07-16:

* [NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final) defines GCM, authenticated additional data, tag handling, and the security requirement for IV uniqueness.
* [RFC 5116 — An Interface and Algorithms for Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116) defines AEAD interfaces and the recommended deterministic 96-bit nonce construction using fixed and counter fields.
* [Java SE 21 `Cipher`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Cipher.html) documents `AES/GCM/NoPadding`, AAD ordering, and authenticated decryption behavior.
* [Java SE 21 `GCMParameterSpec`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/spec/GCMParameterSpec.html) defines the tag-length and IV parameter mapping.
* [OASIS PKCS #11 Cryptographic Token Interface Base Specification Version 3.1](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html) defines `CKM_AES_GCM`, `CK_GCM_PARAMS`, AES object attributes, and separate encrypt/decrypt capabilities.

Implementation and semantic-validation evidence is limited to `REQ-KMS-KEY-LIFECYCLE-002`, `REQ-KMS-PLAINTEXT-CUSTODY-017`, and `REQ-KMS-KEY-POLICY-006`. The lifecycle evidence was independently checked on 2026-07-17 at commit `02ad1c3ec22db94939fe23f03239b57d297745cc`: `mvn -Pcoverage -Djacoco.version=0.8.14 -Dtest=KmsAesGenerationCucumberTest -Dsurefire.failIfNoSpecifiedTests=false clean verify` passed its one scenario and 26 steps on OpenJDK 21.0.11.

The custody evidence was independently checked on 2026-07-17 through promotion commit `09a59601ed65c7b749eff6e144d52825c7da5df4`. The reactor-safe focused command `scripts/verify-kms-acceptance-tests -Dtest=RestrictedPlaintextTypedCustodyMaterialCucumberTest -Dsurefire.failIfNoSpecifiedTests=false` passed 18 scenarios and 522 hook-inclusive steps. Commit `944d85e` gave this runner its current `RestrictedPlaintextTypedCustodyMaterialCucumberTest` name; the `CucumberTest` suffix matches the acceptance module's Surefire aggregate include pattern, so these scenarios are included in ordinary aggregate KMS acceptance execution rather than remaining in a detached characterization runner.

The AES policy-admission implementation and Gherkin were re-read, and its focused semantic validation was rerun on 2026-07-18 at promotion commit `dde33d786c8b7d4774b6f117e2380ab1d5b31a2b`. `scripts/verify-kms-acceptance-tests -Dtest=KmsAesPolicyGateCucumberTest -Dsurefire.failIfNoSpecifiedTests=false` passed all eight expanded scenarios: 104 Gherkin steps plus 48 inherited hooks, reported as 152 passing Cucumber steps. Implementation commit `8bf466145b222f86e6a59e14e4c5166ce4e6d193` supplies [`PolicyEnforcedAesOperationAdmissionUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/PolicyEnforcedAesOperationAdmissionUseCase.java) and the void [`AesProviderEntryPort`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/key/AesProviderEntryPort.java). The acceptance composition uses the actual [`RestrictedLocalPolicyDenialAuditOutboxAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/key/RestrictedLocalPolicyDenialAuditOutboxAdapter.java) and file-channel durability for denial event and commit-marker forces; only the provider-entry port is instrumented.

The lifecycle evidence supports restricted-local AES-256 generation and ordered durable admission only. The custody evidence is bounded to restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only. The policy evidence supports only ordered AES authorization, committed-metadata lifecycle and intrinsic-usage gates, exact configured-denial reconciliation, one pinned configured-policy evaluation, durable restricted-local configured-denial release, and typed void provider-entry handoff. No implementation command or semantic test cited here supports the remaining eight declarations or 50 expanded cases, and all `REQ-KMS-ENCRYPTION-001` through `007` remain `@not-implemented`. Together these checks establish no JCA `Cipher`, encryption/decryption result, nonce or MAGNONCE allocator, MAGRAEAD envelope, AAD, ciphertext, tag, plaintext, terminal key-use audit, AEAD operation idempotency or successful-result replay, production provider wiring or readiness, encrypted or production custody, authentication, HSM backing, migration capability, rollback protection, deployed end-to-end behavior, deployment, physical erasure, assurance, FIPS validation, regulatory conformity, or compliance.

## Related Requirements

Requirement update commit `14e1ee6` removed the stale `@needs-review` tags from the AES requirements below. Promotion commit `09a5960` changed `REQ-KMS-PLAINTEXT-CUSTODY-017` from `@not-implemented` to `@implemented-and-validated`; promotion commit `dde33d7` likewise promoted `REQ-KMS-KEY-POLICY-006`. The current authoritative ADR 0013 inventory is 11 declarations / 77 expanded cases: three declarations / 27 cases are `@implemented-and-validated`, and eight declarations / 50 cases are `@not-implemented`.

* [`REQ-KMS-KEY-LIFECYCLE-002`](../../features/kms/key-lifecycle.feature) — restricted-local AES-256 generation and ordered durable admission only; `@implemented-and-validated` (one declaration and one expanded case). Within that bounded generation contract, the fixed field and initial counter are bound; the separate custody publication/recovery assertion below remains necessary.
* [`REQ-KMS-KEY-LIFECYCLE-008`](../../features/kms/key-lifecycle.feature) — AES disablement, destruction, tombstone, historical-envelope, and exhaustion boundaries; `@not-implemented`.
* [`REQ-KMS-PLAINTEXT-CUSTODY-017`](../../features/kms/restricted-plaintext-custody.feature) — restricted-local schema-3 typed raw-AES/asymmetric publication and recovery with fail-closed validation only; `@implemented-and-validated` (one declaration and 18 expanded cases). Its executable cases assert that every admitted live AES schema-3 record durably stores and binds the exact eight-byte `fixedField` and `initialNextCounter = 0`; this is typed custody context data, not evidence that a nonce allocator or encryption operation is available.
* [`REQ-KMS-KEY-POLICY-006`](../../features/kms/key-policy.feature) — ordered AES policy admission only: authorization; exact committed-handle metadata recovery; lifecycle and operation-specific intrinsic usage; exact configured-denial reconciliation; one pinned configured-policy snapshot; real restricted-local durable configured-denial release; and typed void provider-entry handoff on allowance; `@implemented-and-validated` (one declaration and eight expanded cases). It provides no cryptographic operation or result.
* [`REQ-KMS-ENCRYPTION-001`](../../features/kms/key-encryption.feature) — exact bounded MAGRAEAD v1 encryption and canonical AAD; `@not-implemented`.
* [`REQ-KMS-ENCRYPTION-002`](../../features/kms/key-encryption.feature) — authenticated all-or-nothing decryption; `@not-implemented`.
* [`REQ-KMS-ENCRYPTION-003`](../../features/kms/key-encryption.feature) — intrinsic operation denial before configured policy or provider entry; `@not-implemented`.
* [`REQ-KMS-ENCRYPTION-004`](../../features/kms/key-encryption.feature) — uniform post-gate `DECRYPTION_FAILED`; `@not-implemented`.
* [`REQ-KMS-ENCRYPTION-005`](../../features/kms/key-encryption.feature) — durable nonce reservation, concurrency, and fail-closed recovery; `@not-implemented`. Its executable contract must include the exact MAGNONCE v1 framing, force semantics, recovery classifications, and `ENCRYPTION_NONCE_ALLOCATION_FAILURE` established here.
* [`REQ-KMS-ENCRYPTION-006`](../../features/kms/key-encryption.feature) — permanent exhaustion with continued eligible decryption; `@not-implemented`.
* [`REQ-KMS-ENCRYPTION-007`](../../features/kms/key-encryption.feature) — terminal key-use audit, retry, and replay boundaries; `@not-implemented`. Its executable contract must use key-audit frame v4, the exact required event fields, and `ENCRYPTION_AUDIT_COMMIT_FAILURE` or `DECRYPTION_AUDIT_COMMIT_FAILURE`.
* [`REQ-KMS-KEY-LIFECYCLE-003`](../../features/kms/key-lifecycle.feature) — RSA import; a separate `@placeholder` with `@needs-adr`, not part of AES-GCM scope.

The linked Gherkin statuses identify current requirement state; the validation evidence above applies only to `REQ-KMS-KEY-LIFECYCLE-002`, `REQ-KMS-PLAINTEXT-CUSTODY-017`, and `REQ-KMS-KEY-POLICY-006` at their stated boundaries. No linked status implies implementation or validation of the remaining eight declarations or 50 expanded cases. In particular, all seven `REQ-KMS-ENCRYPTION-*` declarations remain `@not-implemented`.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md) — restricts plaintext custody to explicit development/bootstrap use and separates provider compatibility from assurance.
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md) — supplies the versioned, checksummed recovery-index boundary that must evolve to typed secret material without reinterpreting legacy asymmetric records.
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md) — defines `PENDING_AUDIT → KEY_CREATED → ENABLED → response` and the restricted local audit limitations.
* [ADR 0010 — Establish terminal provider-neutral KMS key destruction](0010-establish-terminal-provider-neutral-kms-key-destruction.md) — defines admission closure, draining, provider-scoped logical destruction, terminal tombstones, and assurance nonclaims.
* [ADR 0011 — Establish durable audited KMS content signing and exact result replay](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md) — provides the exact-result replay model explicitly deferred for AEAD operations here.
* [ADR 0012 — Enforce provider-neutral configured key policy with durable denial audit](0012-enforce-provider-neutral-configured-key-policy-with-durable-denial-audit.md) — defines intrinsic-versus-configured policy, strict gate ordering, stable denial outcomes, and durable denial evidence composed by this decision.
