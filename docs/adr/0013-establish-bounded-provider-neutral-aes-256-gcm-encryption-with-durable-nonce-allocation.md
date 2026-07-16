# ADR 0013 — Establish bounded provider-neutral AES-256-GCM encryption with durable nonce allocation

## Status

Accepted.

Accepted on 2026-07-17. The user explicitly answered “yes” to accepting ADR 0013 and all selections listed in [Human Decisions and Deferred Work](#human-decisions-and-deferred-work). That confirmation establishes this ADR's decision lifecycle status; it does not establish implementation, validation, deployment, HSM, FIPS, assurance, or compliance.

## Context

KMS needs a bounded symmetric-encryption contract without exposing Java Cryptography Architecture (JCA), PKCS #11, or custody-provider vocabulary to consumers. The current executable requirements do not yet provide that contract:

* [`REQ-KMS-KEY-LIFECYCLE-002`](../../features/kms/key-lifecycle.feature) is currently `@not-implemented` and `@needs-review`. It represents `AES_256_GCM` as a key algorithm, uses aggregate `ENCRYPT_DECRYPT` usage, and does not define a secret-key response or custody representation.
* [`REQ-KMS-ENCRYPTION-001` through `004`](../../features/kms/key-encryption.feature) are currently `@not-implemented` and `@needs-review`. They do not define an envelope, authenticated additional data (AAD), nonce allocation, limits, durable success evidence, concurrency, crash recovery, exhaustion, replay, or uniform authenticated-decryption failure semantics.
* The current wrong-key scenario asks for a reason that distinguishes a wrong key. Such detail would create a decryption oracle and is incompatible with one uniform authenticated-decryption failure.
* [ADR 0012](0012-enforce-provider-neutral-configured-key-policy-with-durable-denial-audit.md) reserves `ENCRYPT` and `DECRYPT` policy-operation names but expressly does not establish their execution or denial-audit behavior.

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

The restricted-local custody object for `AES_256` is typed secret material containing exactly 32 raw AES bytes. It is not PKCS #8. Configuration acknowledgement and operator-facing limitations must describe **private and secret key material**, rather than only private keys.

The custody index evolves through an explicit versioned material-kind field. The AES record:

* identifies raw `AES_256` secret material;
* contains no public key or SPKI;
* retains the existing tagged digest binding to the exact final custody object;
* validates that object as exactly 32 bytes during publication and recovery; and
* performs no asymmetric private/public correspondence check.

Existing asymmetric records retain their existing asymmetric PKCS #8 and SPKI meaning. A legacy record is interpreted only as the legacy asymmetric kind. It is never inferred to contain AES material. New typed records distinguish asymmetric PKCS #8 material from raw AES-256 material. Unsupported versions, unknown kinds, ambiguous records, or a kind/algorithm/length mismatch fail closed. There is no silent reinterpretation, in-place rewriting, or implicit migration of existing asymmetric records.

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
key handle:      current strict UTF-8 form, at most 255 bytes
nonce:           exactly 12 bytes / 96 bits
tag:             exactly 16 bytes / 128 bits
total envelope:  at most 1,048,877 bytes
caller AAD:      absent in version 1
```

The 1,048,877-byte envelope maximum is the sum of the fixed fields, the maximum 255-byte handle, the maximum 1,048,576-byte ciphertext, and the detached 16-byte tag. `ciphertextLength` counts only `ciphertext`; it does not include the tag. For this no-padding GCM profile, it is also the exact plaintext length.

The parser requires the exact total length implied by the fields. It rejects trailing bytes, truncation, nonzero or unknown flags, unsupported versions or schemes, a non-canonical or oversized handle, a nonce or tag of any other size, and any length that exceeds the stated bounds. It validates every length and the checked total before slicing, copying, or allocating. No attacker-controlled length may drive an unchecked allocation, integer conversion, integer addition, or provider input.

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

Every integer retains its envelope width and network-byte-order representation. The exact opaque `KeyHandle` bytes are used without normalization, case folding, alias resolution, decoding/re-encoding, or substitution. This AAD binds the Magrathea envelope domain, format version, provider-neutral scheme, exact key handle, and exact ciphertext length. The nonce is not duplicated in AAD because it is already an authenticated GCM input and remains explicitly carried in the envelope.

Version 1 accepts no caller AAD. Adding caller AAD requires a later version and a separate canonical binding decision.

### Durable 96-bit nonce allocation

Every nonce has this exact deterministic shape:

```text
nonce = generated fixedField[64 bits] || unsigned big-endian counter[32 bits]
```

The 64-bit `fixedField` is generated with the key, identifies that key's single restricted-local encryption context, and is durably stored in its typed custody index. The unsigned counter starts at zero. There are exactly `2^32` hard reservations per key. `nextCounter == 2^32` is permanent exhaustion: it cannot wrap, reset, or reserve another nonce.

For each encryption, the application and restricted-local allocator perform this order:

1. Enforce input bounds, authorization, lifecycle eligibility, intrinsic `ENCRYPT`, and configured `ENCRYPT` policy admission.
2. Acquire the in-process JVM mutex and the exclusive cooperating-process nonce-journal lock.
3. Under those locks, revalidate lifecycle eligibility and the current allocator state.
4. If `nextCounter == 2^32`, return `ENCRYPTION_NONCE_EXHAUSTED` without provider invocation.
5. Select `counter = nextCounter`.
6. Append a bounded, versioned, checksummed high-water transition from `nextCounter` to `nextCounter + 1`.
7. Force that complete transition durably.
8. Only after successful force acknowledgement, construct the nonce and permit provider invocation.
9. Release the allocator lock only when the admitted operation's lifecycle and coordination rules permit it.

A failed force acknowledgement permits no provider call. A reservation that committed before any later failure or crash is burned and is never reused. Recovery replays only complete, valid records and resumes strictly at the highest committed high-water mark. A torn tail does not advance state. Complete corruption, an invalid checksum, an unsupported version, an impossible transition, a gap, or ambiguous state fails the allocator store closed; recovery does not scan past it, guess, truncate, reset, or reuse counters.

The JVM mutex prevents overlapping threads from relying on file-lock behavior as a thread mutex. The exclusive process lock prevents cooperating local processes from selecting the same counter. Exactly one nonce-allocation authority may be active for a key and allocator state. This is not a distributed allocation protocol.

Counter exhaustion blocks only new `ENCRYPT`. It does not disable the key, destroy it, reset its counter, or block historical `DECRYPT` while lifecycle and policy still permit decryption.

Copying the key and allocator state into another active authority, restoring an old VM or filesystem snapshot, or performing privileged coordinated rollback can reuse a nonce and violate GCM security. Those threats are outside the restricted-local guarantee and are explicitly deferred.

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

For decryption, the requested `KeyHandle` is subject to the normal authorization, lifecycle, intrinsic `DECRYPT`, and configured `DECRYPT` gates before any attacker-controlled envelope diagnostic is released. After those normal gates, every attacker-controlled framing, binding, and authentication failure returns exactly:

```text
DECRYPTION_FAILED
```

This uniform result includes malformed or oversized envelopes; unsupported version, scheme, or flags; embedded/requested `KeyHandle` mismatch; wrong key; altered AAD-bound header; altered nonce, ciphertext, or tag; truncation; trailing bytes; JCA `AEADBadTagException`; and equivalent provider authentication failures. The response does not reveal which condition occurred and exposes no provider exception, mechanism, native code, or diagnostic.

No plaintext byte may cross the provider/application release boundary until final tag verification succeeds. Any provisional output from a provider `update` call remains internal and is discarded unless `doFinal` authenticates the complete input. Failure returns no partial plaintext.

### Terminal audit release boundaries, retry, and replay

Generation retains durable `KEY_CREATED`. A successful encryption requires durable terminal `KEY_USED_FOR_ENCRYPT` before the envelope is released. A successful decryption requires durable terminal `KEY_USED_FOR_DECRYPT` before plaintext is released. If a required terminal event cannot be durably committed, output is withheld and a stable operational audit failure is returned. For encryption, the reserved nonce remains burned.

A terminal key-use event may contain the caller, exact opaque handle, provider-neutral operation and scheme, timestamp, and stable outcome. It contains no plaintext, ciphertext, envelope, nonce, tag, secret key, provider detail, exception, credential, or transport identifier. A future secret-minimized `KEY_DECRYPTION_FAILED` may record only the same uniform outcome and no detailed failure reason; it is not required by this first slice.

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

The Java 21 infrastructure mapping is internal:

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

The user's explicit acceptance on 2026-07-17 confirms all of these selections:

- [x] `AES_256` as key algorithm and `AES_256_GCM` as the independent per-operation scheme.
- [x] Separate intrinsic and configured-policy `ENCRYPT` and `DECRYPT` values; no aggregate `ENCRYPT_DECRYPT` contract.
- [x] Sealed `GeneratedAsymmetricKey(handle, metadata, subjectPublicKeyInfo)` and `GeneratedSecretKey(handle, metadata)` results.
- [x] Typed raw 32-byte AES custody and recovery-index evolution, with legacy records remaining asymmetric and never silently reinterpreted.
- [x] Ordered generation release only after `PENDING_AUDIT → KEY_CREATED → ENABLED` is durable.
- [x] Exact network-order MAGRAEAD v1 envelope, one-MiB plaintext limit, 255-byte handle limit, 1,048,877-byte total limit, 96-bit nonce, 128-bit tag, canonical internal AAD, and no caller AAD.
- [x] `generated fixedField[64] || unsigned counter[32]`, durable forced high-water advancement before provider entry, one active authority, and exactly `2^32` hard reservations.
- [x] ADR 0012 gate ordering, uniform post-gate `DECRYPTION_FAILED`, and no partial plaintext.
- [x] Durable `KEY_USED_FOR_ENCRYPT` before envelope release and `KEY_USED_FOR_DECRYPT` before plaintext release, without ADR 0011-grade exact result replay or idempotency.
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

`REQ-KMS-KEY-LIFECYCLE-003` RSA import is a separate placeholder requiring its own ADR. It must decide RSA taxonomy and algorithm-policy acceptability, import formats and structural validation, authorization and stable operation identity, plaintext-ingestion and memory risks, `IMPORTED` metadata, software versus PKCS #11 import, sensitive/non-extractable attributes, audit, retry, crash, rejection, and destruction semantics. Its current Gherkin remains `@not-implemented` and `@needs-review`; this ADR does not modify it or any other Gherkin.

## Evidence

Decision acceptance evidence: on 2026-07-17, the user explicitly answered “yes” to accepting ADR 0013 and all selections in the acceptance list. This establishes the `Accepted` lifecycle status only; it is not implementation or validation evidence.

The following is design source evidence for this accepted decision. Sources reviewed on 2026-07-16:

* [NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final) defines GCM, authenticated additional data, tag handling, and the security requirement for IV uniqueness.
* [RFC 5116 — An Interface and Algorithms for Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116) defines AEAD interfaces and the recommended deterministic 96-bit nonce construction using fixed and counter fields.
* [Java SE 21 `Cipher`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/Cipher.html) documents `AES/GCM/NoPadding`, AAD ordering, and authenticated decryption behavior.
* [Java SE 21 `GCMParameterSpec`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/crypto/spec/GCMParameterSpec.html) defines the tag-length and IV parameter mapping.
* [OASIS PKCS #11 Cryptographic Token Interface Base Specification Version 3.1](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html) defines `CKM_AES_GCM`, `CK_GCM_PARAMS`, AES object attributes, and separate encrypt/decrypt capabilities.

No implementation command, semantic test, deployment check, provider integration, HSM test, FIPS review, or compliance assessment supports this ADR, and none is claimed.

## Related Requirements

* [`REQ-KMS-KEY-LIFECYCLE-002`](../../features/kms/key-lifecycle.feature) — AES key generation; currently `@not-implemented` and `@needs-review`; its algorithm, usage, response, custody, and admission wording must be revised to align with this accepted decision before implementation.
* [`REQ-KMS-ENCRYPTION-001`](../../features/kms/key-encryption.feature) — encryption; currently `@not-implemented` and `@needs-review`; missing the bounded v1 envelope, nonce, policy, and audit protocol.
* [`REQ-KMS-ENCRYPTION-002`](../../features/kms/key-encryption.feature) — decryption; currently `@not-implemented` and `@needs-review`; missing independent `DECRYPT` policy admission and authenticated all-or-nothing output.
* [`REQ-KMS-ENCRYPTION-003`](../../features/kms/key-encryption.feature) — intrinsic encryption denial; currently `@not-implemented` and `@needs-review`; it must use intrinsic `ENCRYPT` and `KEY_USAGE_DENIED`, not aggregate usage or a configured-policy denial.
* [`REQ-KMS-ENCRYPTION-004`](../../features/kms/key-encryption.feature) — decryption failure; currently `@not-implemented` and `@needs-review`; its detailed wrong-key message must become uniform `DECRYPTION_FAILED` with no plaintext release.
* [`REQ-KMS-KEY-LIFECYCLE-003`](../../features/kms/key-lifecycle.feature) — RSA import; currently `@not-implemented` and `@needs-review`; architecturally a separate placeholder requiring its own ADR, not part of AES-GCM scope.

The linked Gherkin statuses identify current requirement state only. They provide no implementation or validation evidence for this ADR.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md) — restricts plaintext custody to explicit development/bootstrap use and separates provider compatibility from assurance.
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md) — supplies the versioned, checksummed recovery-index boundary that must evolve to typed secret material without reinterpreting legacy asymmetric records.
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md) — defines `PENDING_AUDIT → KEY_CREATED → ENABLED → response` and the restricted local audit limitations.
* [ADR 0010 — Establish terminal provider-neutral KMS key destruction](0010-establish-terminal-provider-neutral-kms-key-destruction.md) — defines admission closure, draining, provider-scoped logical destruction, terminal tombstones, and assurance nonclaims.
* [ADR 0011 — Establish durable audited KMS content signing and exact result replay](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md) — provides the exact-result replay model explicitly deferred for AEAD operations here.
* [ADR 0012 — Enforce provider-neutral configured key policy with durable denial audit](0012-enforce-provider-neutral-configured-key-policy-with-durable-denial-audit.md) — defines intrinsic-versus-configured policy, strict gate ordering, stable denial outcomes, and durable denial evidence composed by this decision.
