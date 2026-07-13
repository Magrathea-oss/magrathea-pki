# ADR 0008 — Persist a restricted plaintext custody recovery index

## Status

Accepted as an architectural decision.

Implementation status: partially implemented relative to this amended decision. `REQ-KMS-PLAINTEXT-CUSTODY-009` is `@implemented-and-validated` for the current recovery-index behavior, but that implementation commits generated keys directly as `ENABLED`. The `PENDING_AUDIT` admission state and durable lifecycle transition required by this amendment are not implemented. This ADR does not claim that the three-phase admission protocol or reconciliation behavior exists.

## Context

ADR 0007 permits `PlainFileKeyStoreAdapter` only for explicitly selected development and bootstrap custody. Its final files contain complete plaintext PKCS#8 private keys at opaque-handle paths. PKCS#8 alone does not retain the provider-neutral `KeyMetadata` snapshot or an independently encoded public key, so scanning those files after restart cannot preserve the identity required by `REQ-KMS-PLAINTEXT-CUSTODY-009`, including the original `createdAt`.

Recovery also has a different purpose from security audit. A restart index can reconstruct custody metadata, but it cannot prove who requested an operation, why it was authorized, or whether a `KEY_CREATED` audit/outbox record was durably committed. Treating a recovery index as audit evidence would blur the separate durability requirement in `REQ-KMS-PLAINTEXT-CUSTODY-010` and the fail-closed admission behavior approved for `REQ-KMS-PLAINTEXT-CUSTODY-011`.

The recovery design must preserve the existing publication guarantee: a final opaque-handle path must never expose a partial private key. It must also account for crashes between durable private-key publication and durable metadata recording without making an unindexed key usable.

## Decision

### Restricted internal format

Each final private-key file remains the raw, complete DER PKCS#8 value at its opaque-handle path. Metadata is not wrapped into that file and no provider-specific identifier enters the KMS application or domain contracts.

The adapter maintains a separate, versioned, append-only, checksummed custody index journal inside the restricted custody directory. This journal is internal infrastructure for `PlainFileKeyStoreAdapter`. It is a restricted plaintext format: it is not a portable regulated-custody format, public API, interchange contract, audit log, or compliance artifact.

A committed key-publication record contains:

* a format magic value and schema version;
* a strictly increasing, gap-free commit sequence number;
* the opaque handle;
* every `KeyMetadata` field: algorithm, complete usage set, label, lifecycle state, origin, and the original `createdAt` with lossless instant precision; for a newly generated key, the first committed lifecycle state is always `PENDING_AUDIT`;
* the public key as the complete DER SubjectPublicKeyInfo byte sequence;
* a tagged SHA-256 digest of the exact DER PKCS#8 bytes in the final key file; and
* a SHA-256 record checksum over the stored framing, schema version, sequence, and payload, excluding only the checksum field itself.

Records are self-delimiting frames with a declared frame length. Variable-width text and byte fields are length-delimited; enum values use stable KMS identities rather than Java ordinals; usages have a canonical order; and `createdAt` uses signed epoch seconds plus nanoseconds. These rules make the stored handle, metadata, DER SubjectPublicKeyInfo, and digest unambiguous without making the journal a consumer-facing serialization contract. The checksum detects torn writes and accidental corruption; it is not a MAC, signature, or audit proof.

The journal and any journal-creation artifact are subject to the same no-follow, regular-file, configured-owner, and owner-only POSIX boundary as the custody directory and private-key files. A schema version unsupported by the running adapter is rejected rather than guessed or migrated implicitly.

### Commit and fsync ordering

The journal must exist durably before accepting generation. Initial journal creation uses an exclusively created owner-only regular file in the custody directory, fsyncs that file, and then fsyncs the custody directory so the journal directory entry is durable. An existing journal is opened without following symbolic links and validated before use. The initial format does not replace or rotate the journal during generation.

For one generated key, custody persistence occurs in this order:

1. Exclusively create an identifiable `.pending-*` regular file in the custody directory, write the complete DER PKCS#8 value, set and verify required ownership and mode, and fsync the pending file.
2. Atomically publish that file without replacement at the absent opaque-handle path.
3. Fsync the custody directory. This makes the final entry, its complete content association, and removal of the renamed pending entry durable before metadata commit begins.
4. Construct the complete next journal frame from the published key, DER SubjectPublicKeyInfo, metadata snapshot in lifecycle state `PENDING_AUDIT`, PKCS#8 digest, schema version, and next commit sequence; append the complete frame to the append-only journal.
5. Fsync the journal file. Only after this fsync is the initial index record committed and the key recoverable for internal reconciliation. It is not yet admitted for client visibility or use.

No additional directory fsync is needed for an append to the already durable journal entry because that append changes file content, not directory metadata. Any future design that creates, renames, replaces, or rotates a journal must fsync the affected directory after that directory operation before considering the new journal durable.

The custody stage may report a generated key as recoverable only after both the final key publication and the complete `PENDING_AUDIT` index record are durable in that order. This condition does not authorize the overall use case to return generation success: the matching security audit/outbox commit and the later durable `ENABLED` transition remain separate.

After the application has durably committed the matching `KEY_CREATED` outbox event, custody appends a versioned, checksummed lifecycle-transition record for the same handle from `PENDING_AUDIT` to `ENABLED` and fsyncs the journal. The transition is committed only after that fsync. A transition is valid only when its referenced initial record exists, its prior state is `PENDING_AUDIT`, and recovery can establish that the matching outbox event is durably committed. A missing, torn, malformed, or invalid transition leaves the effective state `PENDING_AUDIT`; recovery never infers `ENABLED` merely from key-file presence or outbox presence.

A crash after step 3 but before step 5 can leave a published key without a committed index record. Such a file is not a recoverable or usable key. Recovery surfaces it only as an internal orphan finding, without assigning reconstructed metadata. No automatic activation, quarantine, or deletion occurs.

### Recovery validation

Recovery first validates the journal as a bounded sequence of frames. It recognizes only complete records with supported schema, valid framing and checksum, and the expected next commit sequence. A final EOF inside an otherwise well-framed last record is treated as a trailing torn append: that incomplete record is not committed and is ignored, while earlier complete records remain eligible. The adapter may truncate that tail only through a separately validated repair operation; ordinary recovery need not mutate it.

A complete frame with a checksum mismatch, malformed or out-of-bounds framing, invalid field encoding, duplicate or nonconsecutive sequence, duplicate committed handle, unsupported schema, or corruption before the trailing frame boundary is corruption, not a safe torn tail. Recovery fails closed for the affected custody store rather than skipping past the record or returning a partial usable inventory. No malformed, truncated, or checksum-invalid record is ever recognized as committed.

For every complete checksum-valid record, recovery resolves the opaque-handle path without following symbolic links and requires an owner-correct regular file. It reads the exact final file, verifies its tagged SHA-256 digest, parses the complete PKCS#8 private key and recorded DER SubjectPublicKeyInfo according to the recorded algorithm, and performs an algorithm-appropriate cryptographic correspondence check proving that they are the same key pair. Trailing bytes, an algorithm mismatch, parse failure, digest mismatch, or failed key-pair check causes fail-closed recovery rather than admission of that key.

Only after those checks does recovery recreate the handle and the full metadata snapshot. It preserves the recorded `createdAt` exactly; restart time is never substituted. It uses the recorded SubjectPublicKeyInfo as the recovered public identity after correspondence has been verified. Recovery replays complete valid lifecycle transitions in sequence, preserving `PENDING_AUDIT` across restart unless a complete durable transition to `ENABLED` exists and its matching durable outbox event can be established.

Files named as `.pending-*` artifacts are ignored as incomplete publication artifacts: recovery does not list, parse, or use them as keys. Reserved journal files are likewise never interpreted as opaque-handle key files. A final regular key file with no complete committed matching journal record is reported only as an unusable orphan for later reconciliation.

A recovered `PENDING_AUDIT` key is omitted from every ordinary key list, denied to direct client reads, and denied to every cryptographic operation regardless of requested usage. It is visible only through an internal reconciliation view that reports the key and whether a complete matching `KEY_CREATED` outbox event exists. Internal visibility does not authorize mutation: this decision defines no automatic activation, quarantine, or deletion. `QUARANTINED` remains a distinct future operator or security disposition and is not a synonym for incomplete admission.

### Separation from security audit and outbox

The custody journal answers only whether restricted plaintext key bytes and their metadata can be reconstructed consistently. Its sequence and checksum provide local recovery integrity, not actor attribution, authorization evidence, non-repudiation, or tamper-evident security audit.

A committed custody record is therefore not a `KEY_CREATED` event and cannot satisfy the durable audit/outbox requirement. Audit/outbox storage has its own commit, recovery, retention, and integrity semantics. The stores remain separate and coordinate only through the ordered admission protocol in ADR 0009.

## Consequences

Restart recovery can preserve the same handle, private/public key identity, complete metadata, and original creation time without changing provider-neutral KMS contracts or wrapping the existing raw PKCS#8 final files.

Generation acquires ordered durability boundaries after final key publication for the initial `PENDING_AUDIT` record and, after the separate outbox commit, the `ENABLED` transition. Extra writes and fsyncs increase latency, and generation concurrency must serialize allocation and append of commit sequences. The implementation must bound frame sizes and journal growth to prevent malformed or oversized input from exhausting resources.

A crash can create an unusable orphan between the key-file and journal commits. This is intentional fail-closed behavior: the design never fabricates metadata from PKCS#8 or treats an unindexed final file as usable. Operational orphan disposition, quarantine, mutation through reconciliation, and deletion remain later decisions.

The append-only journal supports deterministic torn-tail detection and the admission transition defined here, but needs future policy for compaction, other lifecycle changes, migration, backup, and repair. Those policies must retain crash ordering and must not silently turn the restricted plaintext format into a general or regulated storage contract.

The index contains labels and other metadata in plaintext alongside plaintext private-key custody. Owner-only POSIX controls reduce accidental exposure but do not provide encryption, tamper authenticity, rollback protection, durable audit, or regulated-production assurance.

## Alternatives Considered

Embedding metadata and the public key in a new envelope around each PKCS#8 value was rejected because it would change the established final-file invariant and complicate compatibility with already published raw PKCS#8 files.

Reconstructing metadata by scanning PKCS#8 files was rejected because PKCS#8 does not preserve the complete `KeyMetadata` snapshot, especially label, usages, lifecycle state, origin, and original `createdAt`; inferred metadata would violate identity preservation.

Using mutable per-key sidecar files was rejected because coordinated durability across each private-key file and sidecar would create more independently replaceable states and would not provide one ordered commit history for detecting torn metadata publication.

Using the security audit/outbox as the recovery index was rejected because custody reconstruction and security audit have different evidence, access, retention, and failure semantics. Metadata recovery is not audit evidence.

Storing private-key bytes in the journal was rejected because it would duplicate plaintext secret material, enlarge the crash surface, and make secure disposal and reconciliation harder. The digest binds a record to the single final PKCS#8 file without duplicating it.

Treating every final opaque-handle file as usable even without an index record was rejected because doing so would require inventing metadata and could expose a key whose generation never crossed the recovery commit boundary.

## Unresolved Implementation Choices

The concrete reserved journal filename, fixed header widths, maximum record and field sizes, append locking primitive, and whether writes use gathering I/O or a preassembled frame remain implementation choices. They must preserve the framing and durability invariants above and be fixed by tests before the format is written.

The algorithm-specific mechanism used to prove private/public key correspondence may derive the public key where safely supported or perform an internal sign/verify challenge. It must not expose private material, alter provider-neutral contracts, or admit a key without cryptographic correspondence evidence.

Journal compaction, authenticated integrity, rollback detection, backup, schema migration, lifecycle transitions other than `PENDING_AUDIT` to `ENABLED`, orphan disposition, reconciliation commands, and repair tooling require later decisions and executable requirements. `QUARANTINED`, deletion, and any operator/security disposition remain future decisions; no automatic disposition is authorized.

## Evidence

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md) establishes that `PlainFileKeyStoreAdapter` is restricted development/bootstrap plaintext custody behind provider-neutral KMS contracts and provides no production or compliance assurance.
* [`REQ-KMS-PLAINTEXT-CUSTODY-009`](../../features/kms/restricted-plaintext-custody.feature) requires restart recovery to preserve the handle, private/public key identity, complete metadata including original `createdAt`, and to ignore incomplete pending files. It is `@implemented-and-validated` for the current direct-to-`ENABLED` recovery behavior, which is partial relative to this amended admission protocol.
* The same feature separates durable custody recovery (`REQ-KMS-PLAINTEXT-CUSTODY-009`), durable `KEY_CREATED` audit/outbox success (`REQ-KMS-PLAINTEXT-CUSTODY-010`), and controlled fail-closed behavior (`REQ-KMS-PLAINTEXT-CUSTODY-011`). The feature's current proposed `QUARANTINED` wording has not implemented the approved `PENDING_AUDIT` protocol and remains `@not-implemented` and `@needs-review`.

## Related Requirements

* `REQ-KMS-PLAINTEXT-CUSTODY-009` — `@implemented-and-validated` only for current recovery behavior; partial relative to the amended `PENDING_AUDIT` and transition semantics.
* `REQ-KMS-PLAINTEXT-CUSTODY-010` — `@implemented-and-validated` only for the current two-stage custody-then-outbox success gate; partial relative to the newly approved three-phase admission protocol.
* `REQ-KMS-PLAINTEXT-CUSTODY-011` — the approved `PENDING_AUDIT` protocol is not implemented; the current requirement remains `@not-implemented` and `@needs-review`.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md)
