package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.key.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.key.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/** Internal append-only recovery journal for restricted plaintext custody. */
final class CustodyRecoveryIndex {
    static final String FILE_NAME = ".custody-recovery-index-v1";
    static final long MAX_JOURNAL_BYTES = 16L * 1024L * 1024L;
    static final int MAX_FRAME_BYTES = 64 * 1024;
    private static final int MAGIC = 0x4d4b5249; // MKRI
    private static final short LEGACY_SCHEMA_VERSION = 1;
    private static final short DESTRUCTION_SCHEMA_VERSION = 2;
    private static final byte DESTROYING_RECORD = 1;
    private static final byte TOMBSTONE_RECORD = 2;
    private static final int CHECKSUM_BYTES = 32;
    private static final int MAX_HANDLE_BYTES = 255;
    private static final int MAX_LABEL_BYTES = 4096;
    private static final int MAX_TOKEN_BYTES = 64;
    private static final int MAX_SPKI_BYTES = 8192;
    private static final long MAX_PRIVATE_KEY_BYTES = 16 * 1024L;
    private static final String PRIVATE_KEY_DIGEST_TAG = "SHA-256";
    private static final byte[] CORRESPONDENCE_CHALLENGE =
            "magrathea-restricted-custody-recovery-v1".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern SAFE_HANDLE = Pattern.compile("[A-Za-z0-9_-]{1,255}");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final Map<Path, ReentrantLock> JVM_LOCKS = new ConcurrentHashMap<>();

    private final Path custodyDirectory;
    private final Path journal;
    private final UserPrincipal expectedOwner;
    private final CustodyPublicationDurability durability;
    private final RecoveryIndexDurability indexDurability;
    private final ReentrantLock jvmLock;
    private final Map<KeyHandle, JournalRecord> committed = new LinkedHashMap<>();

    CustodyRecoveryIndex(
            Path custodyDirectory,
            UserPrincipal expectedOwner,
            CustodyPublicationDurability durability,
            RecoveryIndexDurability indexDurability) throws IOException {
        this.custodyDirectory = custodyDirectory;
        this.journal = custodyDirectory.resolve(FILE_NAME);
        this.expectedOwner = expectedOwner;
        this.durability = durability;
        this.indexDurability = indexDurability;
        this.jvmLock = JVM_LOCKS.computeIfAbsent(journal.toAbsolutePath().normalize(), ignored -> new ReentrantLock());
        ensureDurableJournal();
        reloadAndValidate();
    }

    RecoveredCustodiedKey recoverCommitted(KeyHandle handle) {
        JournalRecord record = committed.get(handle);
        if (record == null) {
            throw new KeyCustodyFailure(
                    "No committed restricted custody recovery record for handle " + handle.token(),
                    new IOException("Committed handle is absent"));
        }
        return record.recovered();
    }

    List<RecoveredCustodiedKey> recoverAllCommitted() {
        return committed.values().stream().map(JournalRecord::recovered).toList();
    }

    boolean isReserved(KeyHandle handle) {
        return committed.containsKey(handle);
    }

    Optional<KeyDestructionTombstone> findTombstone(KeyHandle handle) {
        JournalRecord record = committed.get(handle);
        return record == null ? Optional.empty() : Optional.ofNullable(record.tombstone());
    }

    Optional<KeyDestructionTombstone> findTombstoneByOperationId(
            DestructionOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        return committed.values().stream()
                .map(JournalRecord::tombstone)
                .filter(Objects::nonNull)
                .filter(tombstone -> operationId.equals(tombstone.operationId()))
                .findFirst();
    }

    Optional<KeyDestructionRecoveryState> findDestructionRecovery(KeyHandle handle) {
        JournalRecord record = committed.get(handle);
        if (record == null || record.operationId() == null) {
            return Optional.empty();
        }
        return Optional.of(new KeyDestructionRecoveryState(
                handle,
                record.operationId(),
                record.callerIdentity(),
                record.requestedAt(),
                Optional.ofNullable(record.tombstone())));
    }

    void appendCommitted(
            KeyHandle handle,
            KeyMetadata metadata,
            byte[] subjectPublicKeyInfo,
            byte[] privateKey) throws IOException, GeneralSecurityException {
        Objects.requireNonNull(handle, "handle");
        Objects.requireNonNull(metadata, "metadata");
        if (metadata.state() == KeyLifecycleState.DESTROYING
                || metadata.state() == KeyLifecycleState.DESTROYED) {
            throw new IOException("Initial custody records cannot bypass the destruction protocol");
        }
        validateKeyIdentity(metadata.algorithm(), privateKey, subjectPublicKeyInfo);
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException("Custody recovery journal has an unrepaired trailing torn append");
            }
            List<JournalRecord> current = snapshot.records();
            Map<KeyHandle, JournalRecord> byHandle = indexByHandle(current);
            if (byHandle.containsKey(handle)) {
                throw new IOException("Duplicate committed custody handle: " + handle.token());
            }
            long sequence = current.size() + 1L;
            byte[] frame = encodeFrame(sequence, handle, metadata, subjectPublicKeyInfo, sha256(privateKey));
            long size = channel.size();
            if (size + frame.length > MAX_JOURNAL_BYTES) {
                throw new IOException("Custody recovery journal size limit exceeded");
            }
            channel.position(size);
            indexDurability.appendAndForce(channel, frame);
            RecoveredCustodiedKey recovered =
                    new RecoveredCustodiedKey(handle, subjectPublicKeyInfo, metadata);
            byHandle.put(handle, JournalRecord.live(sequence, recovered, sha256(privateKey)));
            committed.clear();
            committed.putAll(byHandle);
        } finally {
            jvmLock.unlock();
        }
    }

    void appendMetadataTransition(KeyHandle handle, KeyMetadata metadata)
            throws IOException, GeneralSecurityException {
        Objects.requireNonNull(handle, "handle");
        Objects.requireNonNull(metadata, "metadata");
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException("Custody recovery journal has an unrepaired trailing torn append");
            }
            List<JournalRecord> current = snapshot.records();
            Map<KeyHandle, JournalRecord> byHandle = indexByHandle(current);
            JournalRecord existingRecord = byHandle.get(handle);
            if (existingRecord == null) {
                throw new IOException("Cannot transition absent committed custody handle: " + handle.token());
            }
            RecoveredCustodiedKey existing = existingRecord.recovered();
            if (metadata.state() != KeyLifecycleState.ENABLED
                    && metadata.state() != KeyLifecycleState.DISABLED) {
                throw new IOException("Generic metadata transition cannot bypass terminal destruction records");
            }
            KeyMetadata expected = expectedTransition(existing.metadata(), metadata.state());
            if (!expected.equals(metadata)) {
                throw new IOException("Custody metadata transition does not preserve the legal metadata snapshot");
            }
            byte[] privateKey = readPrivateKeyFile(handle);
            validateKeyIdentity(metadata.algorithm(), privateKey, existing.subjectPublicKeyInfo());
            long sequence = current.size() + 1L;
            byte[] frame = encodeFrame(
                    sequence, handle, metadata, existing.subjectPublicKeyInfo(), sha256(privateKey));
            long size = channel.size();
            if (size + frame.length > MAX_JOURNAL_BYTES) {
                throw new IOException("Custody recovery journal size limit exceeded");
            }
            channel.position(size);
            indexDurability.appendAndForce(channel, frame);
            byHandle.put(handle, JournalRecord.live(sequence, new RecoveredCustodiedKey(
                    handle, existing.subjectPublicKeyInfo(), metadata), sha256(privateKey)));
            committed.clear();
            committed.putAll(byHandle);
        } finally {
            jvmLock.unlock();
        }
    }

    KeyMetadata appendDestroyingIntent(
            KeyHandle handle,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt) throws IOException {
        Objects.requireNonNull(handle, "handle");
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(callerIdentity, "callerIdentity");
        Objects.requireNonNull(requestedAt, "requestedAt");
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException("Custody recovery journal has an unrepaired trailing torn append");
            }
            Map<KeyHandle, JournalRecord> byHandle = indexByHandle(snapshot.records());
            JournalRecord existing = byHandle.get(handle);
            if (existing == null) {
                throw new IOException("Cannot destroy absent committed custody handle: " + handle.token());
            }
            if (snapshot.records().stream().anyMatch(record -> operationId.equals(record.operationId()))) {
                throw new IOException("Destruction operation identity is already reserved");
            }
            KeyMetadata destroying = existing.recovered().metadata().beginTerminalDestruction();
            long sequence = snapshot.records().size() + 1L;
            byte[] frame = encodeDestructionFrame(
                    sequence,
                    DESTROYING_RECORD,
                    handle,
                    destroying,
                    existing.recovered().subjectPublicKeyInfo(),
                    existing.privateKeyDigest(),
                    operationId,
                    callerIdentity,
                    requestedAt,
                    existing.recovered().metadata().state(),
                    null,
                    null,
                    null);
            appendFrame(channel, frame);
            JournalRecord intent = JournalRecord.intent(
                    sequence,
                    new RecoveredCustodiedKey(handle, existing.recovered().subjectPublicKeyInfo(), destroying),
                    existing.privateKeyDigest(),
                    operationId,
                    callerIdentity,
                    requestedAt,
                    existing.recovered().metadata().state());
            byHandle.put(handle, intent);
            committed.clear();
            committed.putAll(byHandle);
            return destroying;
        } finally {
            jvmLock.unlock();
        }
    }

    DestructionMaterial destructionMaterial(KeyHandle handle, DestructionOperationId operationId) throws IOException {
        JournalRecord record = committed.get(handle);
        if (record == null
                || record.recovered().metadata().state() != KeyLifecycleState.DESTROYING
                || !operationId.equals(record.operationId())) {
            throw new IOException("No matching durable DESTROYING intent for handle " + handle.token());
        }
        return new DestructionMaterial(record.privateKeyDigest());
    }

    KeyDestructionTombstone appendDestroyedTombstone(
            KeyHandle handle,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            Instant completedAt,
            KeyMaterialDestructionReceipt receipt) throws IOException {
        Objects.requireNonNull(completedAt, "completedAt");
        Objects.requireNonNull(receipt, "receipt");
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException("Custody recovery journal has an unrepaired trailing torn append");
            }
            Map<KeyHandle, JournalRecord> byHandle = indexByHandle(snapshot.records());
            JournalRecord intent = byHandle.get(handle);
            if (intent == null
                    || intent.recovered().metadata().state() != KeyLifecycleState.DESTROYING
                    || !operationId.equals(intent.operationId())
                    || !callerIdentity.equals(intent.callerIdentity())
                    || !requestedAt.equals(intent.requestedAt())) {
                throw new IOException("Tombstone does not match the durable DESTROYING intent");
            }
            if (readAttributesIfPresent(keyPath(handle)) != null) {
                throw new IOException("Cannot commit DESTROYED while provider key material remains addressable");
            }
            KeyMetadata destroyed = intent.recovered().metadata().completeTerminalDestruction();
            long sequence = snapshot.records().size() + 1L;
            byte[] frame = encodeDestructionFrame(
                    sequence,
                    TOMBSTONE_RECORD,
                    handle,
                    destroyed,
                    new byte[0],
                    new byte[0],
                    operationId,
                    callerIdentity,
                    requestedAt,
                    intent.priorState(),
                    completedAt,
                    receipt.providerIdentity(),
                    receipt.assuranceScope());
            appendFrame(channel, frame);
            KeyDestructionTombstone tombstone = new KeyDestructionTombstone(
                    handle,
                    operationId,
                    callerIdentity,
                    requestedAt,
                    completedAt,
                    intent.priorState(),
                    destroyed,
                    receipt.providerIdentity(),
                    receipt.assuranceScope());
            byHandle.put(handle, JournalRecord.tombstone(sequence, tombstone));
            committed.clear();
            committed.putAll(byHandle);
            return tombstone;
        } finally {
            jvmLock.unlock();
        }
    }

    private void appendFrame(FileChannel channel, byte[] frame) throws IOException {
        long size = channel.size();
        if (size + frame.length > MAX_JOURNAL_BYTES) {
            throw new IOException("Custody recovery journal size limit exceeded");
        }
        channel.position(size);
        indexDurability.appendAndForce(channel, frame);
    }

    private void ensureDurableJournal() throws IOException {
        boolean created = false;
        try {
            Files.createFile(journal, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // The existing journal is validated below without following links.
        }
        verifyJournalBoundary();
        if (created) {
            try (FileChannel channel = openJournal(StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            durability.forceDirectory(custodyDirectory);
        }
    }

    private void reloadAndValidate() throws IOException {
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            committed.clear();
            committed.putAll(indexByHandle(snapshot.records()));
        } finally {
            jvmLock.unlock();
        }
    }

    private JournalSnapshot parseAndValidate(FileChannel channel) throws IOException {
        verifyJournalBoundary();
        long journalSize = channel.size();
        if (journalSize > MAX_JOURNAL_BYTES) {
            throw new IOException("Custody recovery journal exceeds bounded size");
        }
        ByteBuffer journalBytes = ByteBuffer.allocate(Math.toIntExact(journalSize));
        channel.position(0L);
        while (journalBytes.hasRemaining() && channel.read(journalBytes) >= 0) {
            // Continue until the bounded journal is read completely.
        }
        journalBytes.flip();
        List<JournalRecord> recovered = new ArrayList<>();
        long expectedSequence = 1L;
        long committedBytes = 0L;
        Map<KeyHandle, JournalRecord> latestByHandle = new LinkedHashMap<>();
        while (journalBytes.hasRemaining()) {
            if (journalBytes.remaining() < Integer.BYTES) {
                break; // trailing torn length prefix is not committed
            }
            journalBytes.mark();
            int frameLength = journalBytes.getInt();
            if (frameLength < CHECKSUM_BYTES + 32 || frameLength > MAX_FRAME_BYTES) {
                throw new IOException("Malformed or out-of-bounds custody recovery frame length");
            }
            if (journalBytes.remaining() < frameLength) {
                break; // trailing torn frame is not committed
            }
            journalBytes.reset();
            byte[] storedFrame = new byte[Integer.BYTES + frameLength];
            journalBytes.get(storedFrame);
            JournalRecord record = decodeAndValidateFrame(storedFrame, expectedSequence);
            JournalRecord previous = latestByHandle.put(record.recovered().keyHandle(), record);
            if (previous != null) {
                validateTransitionRecord(previous, record);
            }
            recovered.add(record);
            expectedSequence++;
            committedBytes = journalBytes.position();
        }
        validateLatestMaterial(latestByHandle);
        return new JournalSnapshot(List.copyOf(recovered), committedBytes);
    }

    private JournalRecord decodeAndValidateFrame(byte[] storedFrame, long expectedSequence)
            throws IOException {
        int checksumOffset = storedFrame.length - CHECKSUM_BYTES;
        byte[] expectedChecksum = sha256(Arrays.copyOf(storedFrame, checksumOffset));
        byte[] actualChecksum = Arrays.copyOfRange(storedFrame, checksumOffset, storedFrame.length);
        if (!MessageDigest.isEqual(expectedChecksum, actualChecksum)) {
            throw new IOException("Custody recovery record checksum mismatch");
        }
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(
                storedFrame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            if (input.readInt() != MAGIC) {
                throw new IOException("Unsupported custody recovery format magic");
            }
            short schemaVersion = input.readShort();
            if (schemaVersion != LEGACY_SCHEMA_VERSION && schemaVersion != DESTRUCTION_SCHEMA_VERSION) {
                throw new IOException("Unsupported custody recovery schema version");
            }
            long sequence = input.readLong();
            if (sequence != expectedSequence) {
                throw new IOException("Nonconsecutive custody recovery commit sequence");
            }
            byte destructionRecordType = schemaVersion == DESTRUCTION_SCHEMA_VERSION ? input.readByte() : 0;
            String handleToken = readString(input, MAX_HANDLE_BYTES, "handle");
            if (!SAFE_HANDLE.matcher(handleToken).matches()) {
                throw new IOException("Unsafe custody recovery handle encoding");
            }
            KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.findByWireToken(
                            readString(input, MAX_TOKEN_BYTES, "algorithm"))
                    .orElseThrow(() -> new IOException("Unsupported custody recovery algorithm"));
            int usageCount = input.readInt();
            if (usageCount <= 0 || usageCount > KmsKeyUsage.values().length) {
                throw new IOException("Invalid custody recovery usage count");
            }
            List<KmsKeyUsage> orderedUsages = new ArrayList<>();
            String priorUsage = null;
            for (int index = 0; index < usageCount; index++) {
                String usageToken = readString(input, MAX_TOKEN_BYTES, "usage");
                if (priorUsage != null && priorUsage.compareTo(usageToken) >= 0) {
                    throw new IOException("Custody recovery usages are not canonically ordered");
                }
                orderedUsages.add(KmsKeyUsage.findByWireToken(usageToken)
                        .orElseThrow(() -> new IOException("Unsupported custody recovery usage")));
                priorUsage = usageToken;
            }
            String label = readString(input, MAX_LABEL_BYTES, "label");
            KeyLifecycleState state = KeyLifecycleState.findByWireToken(
                            readString(input, MAX_TOKEN_BYTES, "state"))
                    .orElseThrow(() -> new IOException("Unsupported custody recovery lifecycle state"));
            KeyOrigin origin = KeyOrigin.findByWireToken(readString(input, MAX_TOKEN_BYTES, "origin"))
                    .orElseThrow(() -> new IOException("Unsupported custody recovery key origin"));
            Instant createdAt = readInstant(input, "creation");
            byte[] spki = readBytes(input, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            String digestTag = readString(input, MAX_TOKEN_BYTES, "private-key digest tag");
            byte[] privateKeyDigest = readBytes(input, CHECKSUM_BYTES, "private-key digest");
            KeyHandle handle = new KeyHandle(handleToken);
            KeyMetadata metadata = new KeyMetadata(
                    algorithm, Set.copyOf(orderedUsages), label, state, origin, createdAt);
            RecoveredCustodiedKey recovered = new RecoveredCustodiedKey(handle, spki, metadata);

            if (schemaVersion == LEGACY_SCHEMA_VERSION) {
                if (state == KeyLifecycleState.DESTROYING || state == KeyLifecycleState.DESTROYED) {
                    throw new IOException("Legacy recovery records cannot represent terminal destruction");
                }
                if (!PRIVATE_KEY_DIGEST_TAG.equals(digestTag)
                        || privateKeyDigest.length != CHECKSUM_BYTES
                        || input.available() != 0) {
                    throw new IOException("Malformed legacy custody recovery record payload");
                }
                return JournalRecord.live(sequence, recovered, privateKeyDigest);
            }

            String operationToken = readString(
                    input, MAX_HANDLE_BYTES, "destruction operation identity");
            String callerIdentity = readString(input, MAX_LABEL_BYTES, "destruction caller identity");
            if (operationToken.isBlank() || callerIdentity.isBlank()) {
                throw new IOException("Destruction operation and caller identities must not be blank");
            }
            DestructionOperationId operationId = new DestructionOperationId(operationToken);
            Instant requestedAt = readInstant(input, "destruction request");
            KeyLifecycleState priorState = KeyLifecycleState.findByWireToken(
                            readString(input, MAX_TOKEN_BYTES, "prior lifecycle state"))
                    .orElseThrow(() -> new IOException("Unsupported prior lifecycle state"));
            if (destructionRecordType == DESTROYING_RECORD) {
                if (state != KeyLifecycleState.DESTROYING
                        || !PRIVATE_KEY_DIGEST_TAG.equals(digestTag)
                        || privateKeyDigest.length != CHECKSUM_BYTES
                        || input.available() != 0) {
                    throw new IOException("Malformed DESTROYING recovery record payload");
                }
                return JournalRecord.intent(
                        sequence,
                        recovered,
                        privateKeyDigest,
                        operationId,
                        callerIdentity,
                        requestedAt,
                        priorState);
            }
            if (destructionRecordType != TOMBSTONE_RECORD
                    || state != KeyLifecycleState.DESTROYED
                    || !digestTag.isEmpty()
                    || privateKeyDigest.length != 0
                    || spki.length != 0) {
                throw new IOException("Malformed DESTROYED tombstone payload");
            }
            Instant completedAt = readInstant(input, "destruction completion");
            String providerIdentity = readString(input, MAX_LABEL_BYTES, "custody provider identity");
            String assuranceScope = readString(input, MAX_LABEL_BYTES, "destruction assurance scope");
            if (providerIdentity.isBlank() || assuranceScope.isBlank()) {
                throw new IOException("Tombstone provider identity and assurance scope must not be blank");
            }
            if (input.available() != 0) {
                throw new IOException("Tombstone contains unexpected trailing payload");
            }
            return JournalRecord.tombstone(sequence, new KeyDestructionTombstone(
                    handle,
                    operationId,
                    callerIdentity,
                    requestedAt,
                    completedAt,
                    priorState,
                    metadata,
                    providerIdentity,
                    assuranceScope));
        } catch (EOFException truncated) {
            throw new IOException("Malformed complete custody recovery record", truncated);
        } catch (IllegalArgumentException invalidRecord) {
            throw new IOException("Invalid custody recovery record value", invalidRecord);
        }
    }

    private void validateTransitionRecord(JournalRecord previous, JournalRecord current) throws IOException {
        KeyMetadata priorMetadata = previous.recovered().metadata();
        KeyMetadata currentMetadata = current.recovered().metadata();
        if (currentMetadata.state() != KeyLifecycleState.DESTROYED
                && !Arrays.equals(
                        previous.recovered().subjectPublicKeyInfo(),
                        current.recovered().subjectPublicKeyInfo())) {
            throw new IOException("Custody metadata transition changed the committed public-key identity");
        }
        if (!expectedTransition(priorMetadata, currentMetadata.state()).equals(currentMetadata)) {
            throw new IOException("Custody recovery journal contains an illegal metadata transition");
        }
        if (currentMetadata.state() == KeyLifecycleState.DESTROYING
                && current.priorState() != priorMetadata.state()) {
            throw new IOException("DESTROYING intent does not preserve its prior lifecycle state");
        }
        if (currentMetadata.state() == KeyLifecycleState.DESTROYED
                && (!Objects.equals(previous.operationId(), current.operationId())
                        || !Objects.equals(previous.callerIdentity(), current.callerIdentity())
                        || !Objects.equals(previous.requestedAt(), current.requestedAt())
                        || previous.priorState() != current.priorState())) {
            throw new IOException("DESTROYED tombstone does not preserve its destruction intent identity");
        }
    }

    private static KeyMetadata expectedTransition(
            KeyMetadata metadata, KeyLifecycleState requestedTarget) throws IOException {
        try {
            if (metadata.state() == KeyLifecycleState.PENDING_AUDIT) {
                return metadata.completeAuditBackedActivation();
            }
            if (metadata.state() == KeyLifecycleState.ENABLED
                    && requestedTarget == KeyLifecycleState.DISABLED) {
                return metadata.completeOperatorDisable();
            }
            if (metadata.state() == KeyLifecycleState.ENABLED
                    || metadata.state() == KeyLifecycleState.DISABLED) {
                return metadata.beginTerminalDestruction();
            }
            if (metadata.state() == KeyLifecycleState.DESTROYING) {
                return metadata.completeTerminalDestruction();
            }
        } catch (RuntimeException rejected) {
            throw new IOException("Custody recovery journal transition source rejected target", rejected);
        }
        throw new IOException("Custody recovery journal transition source has no approved transition");
    }

    private void validateLatestMaterial(Map<KeyHandle, JournalRecord> latestByHandle) throws IOException {
        for (JournalRecord record : latestByHandle.values()) {
            KeyHandle handle = record.recovered().keyHandle();
            KeyLifecycleState state = record.recovered().metadata().state();
            if (state == KeyLifecycleState.DESTROYED) {
                if (readAttributesIfPresent(keyPath(handle)) != null) {
                    throw new IOException("Destroyed handle still has addressable custody material");
                }
                continue;
            }
            if (state == KeyLifecycleState.DESTROYING
                    && readAttributesIfPresent(keyPath(handle)) == null) {
                continue;
            }
            byte[] privateKey = readAndValidatePrivateKeyFile(handle, record.privateKeyDigest());
            try {
                validateKeyIdentity(
                        record.recovered().metadata().algorithm(),
                        privateKey,
                        record.recovered().subjectPublicKeyInfo());
            } catch (GeneralSecurityException failure) {
                throw new IOException("Custody recovery key identity validation failed", failure);
            }
        }
    }

    private byte[] readAndValidatePrivateKeyFile(KeyHandle handle, byte[] expectedDigest) throws IOException {
        byte[] privateKey = readPrivateKeyFile(handle);
        if (!MessageDigest.isEqual(expectedDigest, sha256(privateKey))) {
            throw new IOException("Committed custody private-key digest mismatch");
        }
        return privateKey;
    }

    private byte[] readPrivateKeyFile(KeyHandle handle) throws IOException {
        Path keyPath = keyPath(handle);
        BasicFileAttributes basic = Files.readAttributes(
                keyPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile() || basic.isSymbolicLink()) {
            throw new IOException("Committed custody key path is symbolic or non-regular");
        }
        PosixFileAttributes posix = Files.readAttributes(
                keyPath, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posix.owner().equals(expectedOwner) || !posix.permissions().equals(FILE_PERMISSIONS)) {
            throw new IOException("Committed custody key path violates owner-only boundary");
        }
        if (basic.size() > MAX_PRIVATE_KEY_BYTES) {
            throw new IOException("Committed custody private-key file exceeds bounded size");
        }
        return Files.readAllBytes(keyPath);
    }

    private Path keyPath(KeyHandle handle) {
        return custodyDirectory.resolve(handle.token() + ".pk8");
    }

    private static BasicFileAttributes readAttributesIfPresent(Path path) throws IOException {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException absent) {
            return null;
        }
    }

    private static Instant readInstant(DataInputStream input, String role) throws IOException {
        long epochSecond = input.readLong();
        int nano = input.readInt();
        try {
            return Instant.ofEpochSecond(epochSecond, nano);
        } catch (RuntimeException invalidInstant) {
            throw new IOException("Invalid custody recovery " + role + " instant", invalidInstant);
        }
    }

    private static void validateKeyIdentity(
            KmsKeyAlgorithm algorithm, byte[] privateKeyBytes, byte[] subjectPublicKeyInfo)
            throws GeneralSecurityException, IOException {
        if (algorithm != KmsKeyAlgorithm.EC_P256) {
            throw new GeneralSecurityException("Unsupported recovery key algorithm: " + algorithm);
        }
        requireSingleDerValue(privateKeyBytes, "PKCS#8");
        requireSingleDerValue(subjectPublicKeyInfo, "SubjectPublicKeyInfo");
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateKeyBytes));
        PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(subjectPublicKeyInfo));
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(privateKey);
        signer.update(CORRESPONDENCE_CHALLENGE);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey);
        verifier.update(CORRESPONDENCE_CHALLENGE);
        if (!verifier.verify(signature)) {
            throw new GeneralSecurityException("PKCS#8 and SubjectPublicKeyInfo do not identify one key pair");
        }
    }

    private static void requireSingleDerValue(byte[] value, String role) throws IOException {
        if (value.length < 2 || (value[0] & 0xff) != 0x30) {
            throw new IOException(role + " is not one DER sequence");
        }
        int firstLength = value[1] & 0xff;
        int headerLength = 2;
        long contentLength;
        if ((firstLength & 0x80) == 0) {
            contentLength = firstLength;
        } else {
            int lengthBytes = firstLength & 0x7f;
            if (lengthBytes == 0 || lengthBytes > 4 || value.length < 2 + lengthBytes) {
                throw new IOException(role + " has invalid DER length");
            }
            headerLength += lengthBytes;
            contentLength = 0;
            for (int index = 0; index < lengthBytes; index++) {
                contentLength = (contentLength << 8) | (value[2 + index] & 0xffL);
            }
            if (contentLength < 128) {
                throw new IOException(role + " uses non-minimal DER length");
            }
        }
        if (headerLength + contentLength != value.length) {
            throw new IOException(role + " contains trailing or truncated bytes");
        }
    }

    private static byte[] encodeFrame(
            long sequence,
            KeyHandle handle,
            KeyMetadata metadata,
            byte[] subjectPublicKeyInfo,
            byte[] privateKeyDigest) throws IOException {
        if (!SAFE_HANDLE.matcher(handle.token()).matches()) {
            throw new IOException("Unsafe custody handle cannot be committed");
        }
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeInt(MAGIC);
            body.writeShort(LEGACY_SCHEMA_VERSION);
            body.writeLong(sequence);
            writeString(body, handle.token(), MAX_HANDLE_BYTES, "handle");
            writeString(body, metadata.algorithm().wireToken(), MAX_TOKEN_BYTES, "algorithm");
            List<KmsKeyUsage> usages = metadata.usages().stream()
                    .sorted(Comparator.comparing(KmsKeyUsage::wireToken))
                    .toList();
            if (usages.isEmpty()) {
                throw new IOException("At least one custody usage is required");
            }
            body.writeInt(usages.size());
            for (KmsKeyUsage usage : usages) {
                writeString(body, usage.wireToken(), MAX_TOKEN_BYTES, "usage");
            }
            writeString(body, metadata.label(), MAX_LABEL_BYTES, "label");
            writeString(body, metadata.state().wireToken(), MAX_TOKEN_BYTES, "state");
            writeString(body, metadata.origin().wireToken(), MAX_TOKEN_BYTES, "origin");
            body.writeLong(metadata.createdAt().getEpochSecond());
            body.writeInt(metadata.createdAt().getNano());
            writeBytes(body, subjectPublicKeyInfo, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            writeString(body, PRIVATE_KEY_DIGEST_TAG, MAX_TOKEN_BYTES, "private-key digest tag");
            writeBytes(body, privateKeyDigest, CHECKSUM_BYTES, "private-key digest");
        }
        int frameLength = bodyBytes.size() + CHECKSUM_BYTES;
        if (frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Custody recovery frame size limit exceeded");
        }
        ByteArrayOutputStream framed = new ByteArrayOutputStream(Integer.BYTES + frameLength);
        try (DataOutputStream output = new DataOutputStream(framed)) {
            output.writeInt(frameLength);
            output.write(bodyBytes.toByteArray());
            output.write(sha256(framed.toByteArray()));
        }
        return framed.toByteArray();
    }

    private static byte[] encodeDestructionFrame(
            long sequence,
            byte recordType,
            KeyHandle handle,
            KeyMetadata metadata,
            byte[] subjectPublicKeyInfo,
            byte[] privateKeyDigest,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            KeyLifecycleState priorState,
            Instant completedAt,
            String providerIdentity,
            String assuranceScope) throws IOException {
        if (!SAFE_HANDLE.matcher(handle.token()).matches()) {
            throw new IOException("Unsafe custody handle cannot be committed");
        }
        if (recordType != DESTROYING_RECORD && recordType != TOMBSTONE_RECORD) {
            throw new IOException("Unsupported destruction recovery record type");
        }
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeInt(MAGIC);
            body.writeShort(DESTRUCTION_SCHEMA_VERSION);
            body.writeLong(sequence);
            body.writeByte(recordType);
            writeString(body, handle.token(), MAX_HANDLE_BYTES, "handle");
            writeString(body, metadata.algorithm().wireToken(), MAX_TOKEN_BYTES, "algorithm");
            List<KmsKeyUsage> usages = metadata.usages().stream()
                    .sorted(Comparator.comparing(KmsKeyUsage::wireToken))
                    .toList();
            body.writeInt(usages.size());
            for (KmsKeyUsage usage : usages) {
                writeString(body, usage.wireToken(), MAX_TOKEN_BYTES, "usage");
            }
            writeString(body, metadata.label(), MAX_LABEL_BYTES, "label");
            writeString(body, metadata.state().wireToken(), MAX_TOKEN_BYTES, "state");
            writeString(body, metadata.origin().wireToken(), MAX_TOKEN_BYTES, "origin");
            writeInstant(body, metadata.createdAt());
            writeBytes(body, subjectPublicKeyInfo, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            writeString(
                    body,
                    recordType == TOMBSTONE_RECORD ? "" : PRIVATE_KEY_DIGEST_TAG,
                    MAX_TOKEN_BYTES,
                    "private-key digest tag");
            writeBytes(body, privateKeyDigest, CHECKSUM_BYTES, "private-key digest");
            writeString(body, operationId.token(), MAX_HANDLE_BYTES, "destruction operation identity");
            writeString(body, callerIdentity, MAX_LABEL_BYTES, "destruction caller identity");
            writeInstant(body, requestedAt);
            writeString(body, priorState.wireToken(), MAX_TOKEN_BYTES, "prior lifecycle state");
            if (recordType == TOMBSTONE_RECORD) {
                writeInstant(body, Objects.requireNonNull(completedAt, "completedAt"));
                writeString(body, providerIdentity, MAX_LABEL_BYTES, "custody provider identity");
                writeString(body, assuranceScope, MAX_LABEL_BYTES, "destruction assurance scope");
            }
        }
        int frameLength = bodyBytes.size() + CHECKSUM_BYTES;
        if (frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Custody destruction recovery frame size limit exceeded");
        }
        ByteArrayOutputStream framed = new ByteArrayOutputStream(Integer.BYTES + frameLength);
        try (DataOutputStream output = new DataOutputStream(framed)) {
            output.writeInt(frameLength);
            output.write(bodyBytes.toByteArray());
            output.write(sha256(framed.toByteArray()));
        }
        return framed.toByteArray();
    }

    private static void writeInstant(DataOutputStream output, Instant value) throws IOException {
        output.writeLong(value.getEpochSecond());
        output.writeInt(value.getNano());
    }

    private void verifyJournalBoundary() throws IOException {
        BasicFileAttributes basic = Files.readAttributes(
                journal, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile() || basic.isSymbolicLink()) {
            throw new IOException("Custody recovery journal is symbolic or non-regular");
        }
        PosixFileAttributes posix = Files.readAttributes(
                journal, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posix.owner().equals(expectedOwner) || !posix.permissions().equals(FILE_PERMISSIONS)) {
            throw new IOException("Custody recovery journal violates owner-only boundary");
        }
    }

    private FileChannel openJournal(OpenOption... requestedOptions) throws IOException {
        Set<OpenOption> options = new java.util.HashSet<>(Arrays.asList(requestedOptions));
        options.add(LinkOption.NOFOLLOW_LINKS);
        return FileChannel.open(journal, options);
    }

    private static Map<KeyHandle, JournalRecord> indexByHandle(List<JournalRecord> records) {
        Map<KeyHandle, JournalRecord> result = new LinkedHashMap<>();
        for (JournalRecord record : records) {
            result.put(record.recovered().keyHandle(), record);
        }
        return result;
    }

    private static void writeString(
            DataOutputStream output, String value, int maximumBytes, String role) throws IOException {
        Objects.requireNonNull(value, role);
        writeBytes(output, value.getBytes(StandardCharsets.UTF_8), maximumBytes, role);
    }

    private static String readString(DataInputStream input, int maximumBytes, String role) throws IOException {
        byte[] value = readBytes(input, maximumBytes, role);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(value))
                    .toString();
        } catch (CharacterCodingException invalidUtf8) {
            throw new IOException("Invalid UTF-8 in custody recovery " + role, invalidUtf8);
        }
    }

    private static void writeBytes(
            DataOutputStream output, byte[] value, int maximumBytes, String role) throws IOException {
        Objects.requireNonNull(value, role);
        if (value.length > maximumBytes) {
            throw new IOException("Custody recovery " + role + " exceeds bounded size");
        }
        output.writeInt(value.length);
        output.write(value);
    }

    private static byte[] readBytes(DataInputStream input, int maximumBytes, String role) throws IOException {
        int length = input.readInt();
        if (length < 0 || length > maximumBytes) {
            throw new IOException("Custody recovery " + role + " has out-of-bounds length");
        }
        byte[] value = input.readNBytes(length);
        if (value.length != length) {
            throw new EOFException("Truncated custody recovery " + role);
        }
        return value;
    }

    private static byte[] sha256(byte[] content) throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256").digest(content);
        } catch (GeneralSecurityException unavailable) {
            throw new IOException("SHA-256 unavailable", unavailable);
        }
    }

    record DestructionMaterial(byte[] privateKeyDigest) {
        DestructionMaterial {
            privateKeyDigest = privateKeyDigest.clone();
        }

        @Override
        public byte[] privateKeyDigest() {
            return privateKeyDigest.clone();
        }
    }

    private record JournalRecord(
            long sequence,
            RecoveredCustodiedKey recovered,
            byte[] privateKeyDigest,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            KeyLifecycleState priorState,
            KeyDestructionTombstone tombstone) {
        private JournalRecord {
            privateKeyDigest = privateKeyDigest.clone();
        }

        @Override
        public byte[] privateKeyDigest() {
            return privateKeyDigest.clone();
        }

        private static JournalRecord live(
                long sequence, RecoveredCustodiedKey recovered, byte[] privateKeyDigest) {
            return new JournalRecord(
                    sequence, recovered, privateKeyDigest, null, null, null, null, null);
        }

        private static JournalRecord intent(
                long sequence,
                RecoveredCustodiedKey recovered,
                byte[] privateKeyDigest,
                DestructionOperationId operationId,
                String callerIdentity,
                Instant requestedAt,
                KeyLifecycleState priorState) {
            return new JournalRecord(
                    sequence,
                    recovered,
                    privateKeyDigest,
                    operationId,
                    callerIdentity,
                    requestedAt,
                    priorState,
                    null);
        }

        private static JournalRecord tombstone(long sequence, KeyDestructionTombstone tombstone) {
            return new JournalRecord(
                    sequence,
                    new RecoveredCustodiedKey(
                            tombstone.keyHandle(), new byte[0], tombstone.metadata()),
                    new byte[0],
                    tombstone.operationId(),
                    tombstone.callerIdentity(),
                    tombstone.requestedAt(),
                    tombstone.priorState(),
                    tombstone);
        }
    }

    private record JournalSnapshot(List<JournalRecord> records, long committedBytes) {
    }

}
