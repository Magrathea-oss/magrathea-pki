package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.infrastructure.kms.custody.CustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.KeyCustodyFailure;
import com.magrathea.trustengine.infrastructure.kms.custody.RecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Internal append-only recovery journal for restricted plaintext custody.
 * <p>
 * This class is the main orchestrator. It delegates serialization to
 * {@link RecoveryIndexSerializer}, integrity verification to {@link RecoveryIndexVerifier},
 * and uses {@link RecoveryIndexEntry} for committed journal entries.
 */
final class CustodyRecoveryIndex {
    static final String FILE_NAME = ".custody-recovery-index-v1";
    static final long MAX_JOURNAL_BYTES = RecoveryIndexSerializer.MAX_JOURNAL_BYTES;
    static final int MAX_FRAME_BYTES = RecoveryIndexSerializer.MAX_FRAME_BYTES;
    static final String TYPED_MATERIAL_DIGEST_TAG = RecoveryIndexSerializer.TYPED_MATERIAL_DIGEST_TAG;
    private static final Map<Path, ReentrantLock> JVM_LOCKS = new ConcurrentHashMap<>();

    private final Path custodyDirectory;
    private final Path journal;
    private final java.nio.file.attribute.UserPrincipal expectedOwner;
    private final boolean rawSecretMaterialAcknowledged;
    private final CustodyPublicationDurability durability;
    private final RecoveryIndexDurability indexDurability;
    private final ReentrantLock jvmLock;
    private final List<ComponentIdentity> admittedPathComponents;
    private final LinuxNoFollowFileDescriptor.ObjectIdentity admittedDirectoryIdentity;
    private final Map<KeyHandle, RecoveryIndexEntry> committed = new LinkedHashMap<>();
    private final Map<KeyHandle, MaterialFileIdentity> admittedMaterialIdentities =
            new LinkedHashMap<>();
    private final RecoveryIndexSerializer serializer;
    private final RecoveryIndexVerifier verifier;

    CustodyRecoveryIndex(
            Path custodyDirectory,
            java.nio.file.attribute.UserPrincipal expectedOwner,
            boolean rawSecretMaterialAcknowledged,
            CustodyPublicationDurability durability,
            RecoveryIndexDurability indexDurability) throws IOException {
        this.custodyDirectory = custodyDirectory.toAbsolutePath().normalize();
        this.journal = this.custodyDirectory.resolve(FILE_NAME);
        this.expectedOwner = expectedOwner;
        this.rawSecretMaterialAcknowledged = rawSecretMaterialAcknowledged;
        this.durability = durability;
        this.indexDurability = indexDurability;
        this.jvmLock = JVM_LOCKS.computeIfAbsent(journal, ignored -> new ReentrantLock());
        this.admittedPathComponents = RecoveryIndexVerifier.capturePathComponentIdentities(
                this.custodyDirectory);
        this.admittedDirectoryIdentity = LinuxNoFollowFileDescriptor
                .pathnameIdentity(this.custodyDirectory)
                .objectIdentity();
        this.serializer = new RecoveryIndexSerializer(rawSecretMaterialAcknowledged);
        this.verifier = new RecoveryIndexVerifier(
                this.custodyDirectory,
                this.journal,
                expectedOwner,
                this.admittedPathComponents,
                this.admittedDirectoryIdentity,
                this.admittedMaterialIdentities,
                this.serializer);
        verifier.verifyCustodyDirectoryBoundary();
        ensureDurableJournal();
        reloadAndValidate();
    }

    RecoveredCustodiedKey recoverCommitted(KeyHandle handle) {
        RecoveryIndexEntry record = committed.get(handle);
        if (record == null) {
            throw new KeyCustodyFailure(
                    "No committed restricted custody recovery record for handle " + handle.token(),
                    new IOException("Committed handle is absent"));
        }
        return record.recovered();
    }

    List<RecoveredCustodiedKey> recoverAllCommitted() {
        return committed.values().stream().map(RecoveryIndexEntry::recovered).toList();
    }

    byte[] loadCommittedRawAes256(KeyHandle handle) throws IOException {
        KeyHandle exactHandle = Objects.requireNonNull(handle, "handle");
        jvmLock.lock();
        try {
            RecoveryIndexEntry record = committed.get(exactHandle);
            if (record == null
                    || !exactHandle.equals(record.recovered().keyHandle())
                    || record.schemaVersion() != RecoveryIndexSerializer.TYPED_MATERIAL_SCHEMA_VERSION
                    || record.materialKind() != MaterialKind.RAW_AES_256
                    || record.recovered().metadata().algorithm() != KmsKeyAlgorithm.AES_256
                    || record.recovered().subjectPublicKeyInfo().length != 0
                    || record.recovered().secretCustodyContext().isEmpty()) {
                throw new IOException(
                        "Committed raw AES-256 custody identity is unavailable");
            }
            return verifier.readAndValidateMaterialFile(
                    exactHandle, record.materialKind(), record.materialDigest());
        } finally {
            jvmLock.unlock();
        }
    }

    boolean isReserved(KeyHandle handle) {
        return committed.containsKey(handle);
    }

    Optional<KeyDestructionTombstone> findTombstone(KeyHandle handle) {
        RecoveryIndexEntry record = committed.get(handle);
        if (record == null) {
            return Optional.empty();
        }
        KeyDestructionTombstone tombstone = record.tombstone();
        return Optional.ofNullable(tombstone);
    }

    Optional<KeyDestructionTombstone> findTombstoneByOperationId(
            DestructionOperationId operationId) {
        Objects.requireNonNull(operationId, "operationId");
        return committed.values().stream()
                .map(entry -> entry.tombstone())
                .filter(Objects::nonNull)
                .filter(t -> operationId.equals(t.operationId()))
                .findFirst();
    }

    Optional<KeyDestructionRecoveryState> findDestructionRecovery(KeyHandle handle) {
        RecoveryIndexEntry record = committed.get(handle);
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
            throw new IOException(
                    "Initial custody records cannot bypass the destruction protocol");
        }
        serializer.validateKeyIdentity(
                metadata.algorithm(), privateKey, subjectPublicKeyInfo);
        MaterialFileIdentity publishedIdentity =
                verifier.materialIdentity(keyPath(handle, MaterialKind.ASYMMETRIC_PKCS8));
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException(
                        "Custody recovery journal has an unrepaired trailing torn append");
            }
            List<RecoveryIndexEntry> current = snapshot.records();
            Map<KeyHandle, RecoveryIndexEntry> byHandle = indexByHandle(current);
            if (byHandle.containsKey(handle)) {
                throw new IOException(
                        "Duplicate committed custody handle: " + handle.token());
            }
            long sequence = current.size() + 1L;
            byte[] digest = serializer.sha256(privateKey);
            byte[] frame = serializer.encodeTypedMaterialFrame(
                    sequence,
                    RecoveryIndexSerializer.LIVE_OR_METADATA_RECORD,
                    handle,
                    metadata,
                    MaterialKind.ASYMMETRIC_PKCS8,
                    subjectPublicKeyInfo,
                    digest,
                    new byte[0],
                    0L,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null);
            appendFrame(channel, frame);
            RecoveredCustodiedKey recovered =
                    new RecoveredCustodiedKey(handle, subjectPublicKeyInfo, metadata);
            byHandle.put(handle, RecoveryIndexEntry.live(
                    sequence,
                    recovered,
                    digest,
                    MaterialKind.ASYMMETRIC_PKCS8,
                    new byte[0],
                    0L,
                    RecoveryIndexSerializer.TYPED_MATERIAL_SCHEMA_VERSION));
            committed.clear();
            committed.putAll(byHandle);
            admittedMaterialIdentities.put(handle, publishedIdentity);
        } finally {
            jvmLock.unlock();
        }
    }

    void validateSecretMaterialForPublication(
            KeyMetadata metadata,
            byte[] secretKey,
            byte[] nonceFixedField,
            long initialNextCounter) throws IOException, GeneralSecurityException {
        Objects.requireNonNull(metadata, "metadata");
        verifier.validateMaterialIdentity(
                MaterialKind.RAW_AES_256,
                metadata.algorithm(),
                secretKey,
                new byte[0],
                nonceFixedField,
                initialNextCounter);
    }

    void appendSecretCommitted(
            KeyHandle handle,
            KeyMetadata metadata,
            byte[] secretKey,
            byte[] nonceFixedField,
            long initialNextCounter) throws IOException, GeneralSecurityException {
        Objects.requireNonNull(handle, "handle");
        Objects.requireNonNull(metadata, "metadata");
        verifier.validateMaterialIdentity(
                MaterialKind.RAW_AES_256,
                metadata.algorithm(),
                secretKey,
                new byte[0],
                nonceFixedField,
                initialNextCounter);
        MaterialFileIdentity publishedIdentity =
                verifier.materialIdentity(keyPath(handle, MaterialKind.RAW_AES_256));
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException(
                        "Custody recovery journal has an unrepaired trailing torn append");
            }
            Map<KeyHandle, RecoveryIndexEntry> byHandle = indexByHandle(snapshot.records());
            if (byHandle.containsKey(handle)) {
                throw new IOException(
                        "Duplicate committed custody handle: " + handle.token());
            }
            long sequence = snapshot.records().size() + 1L;
            byte[] digest = serializer.sha256(secretKey);
            byte[] frame = serializer.encodeTypedMaterialFrame(
                    sequence,
                    RecoveryIndexSerializer.LIVE_OR_METADATA_RECORD,
                    handle,
                    metadata,
                    MaterialKind.RAW_AES_256,
                    new byte[0],
                    digest,
                    nonceFixedField,
                    initialNextCounter,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null);
            appendFrame(channel, frame);
            RecoveredCustodiedKey recovered = new RecoveredCustodiedKey(
                    handle,
                    new byte[0],
                    metadata,
                    Optional.of(new RecoveredSecretCustodyContext(
                            new NonceFixedField(ByteBuffer.wrap(nonceFixedField).getLong()), initialNextCounter)));
            byHandle.put(handle, RecoveryIndexEntry.live(
                    sequence,
                    recovered,
                    digest,
                    MaterialKind.RAW_AES_256,
                    nonceFixedField,
                    initialNextCounter,
                    RecoveryIndexSerializer.TYPED_MATERIAL_SCHEMA_VERSION));
            committed.clear();
            committed.putAll(byHandle);
            admittedMaterialIdentities.put(handle, publishedIdentity);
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
                throw new IOException(
                        "Custody recovery journal has an unrepaired trailing torn append");
            }
            List<RecoveryIndexEntry> current = snapshot.records();
            Map<KeyHandle, RecoveryIndexEntry> byHandle = indexByHandle(current);
            RecoveryIndexEntry existingRecord = byHandle.get(handle);
            if (existingRecord == null) {
                throw new IOException(
                        "Cannot transition absent committed custody handle: " + handle.token());
            }
            RecoveredCustodiedKey existing = existingRecord.recovered();
            if (metadata.state() != KeyLifecycleState.ENABLED
                    && metadata.state() != KeyLifecycleState.DISABLED) {
                throw new IOException(
                        "Generic metadata transition cannot bypass terminal destruction records");
            }
            KeyMetadata expected = verifier.expectedTransition(
                    existing.metadata(), metadata.state());
            if (!expected.equals(metadata)) {
                throw new IOException(
                        "Custody metadata transition does not preserve the legal metadata snapshot");
            }
            byte[] material = verifier.readMaterialFile(handle, existingRecord.materialKind());
            verifier.validateMaterialIdentity(
                    existingRecord.materialKind(),
                    metadata.algorithm(),
                    material,
                    existing.subjectPublicKeyInfo(),
                    existingRecord.nonceFixedField(),
                    existingRecord.initialNextCounter());
            long sequence = current.size() + 1L;
            byte[] digest = serializer.sha256(material);
            byte[] frame = existingRecord.schemaVersion()
                            == RecoveryIndexSerializer.TYPED_MATERIAL_SCHEMA_VERSION
                    ? serializer.encodeTypedMaterialFrame(
                            sequence,
                            RecoveryIndexSerializer.LIVE_OR_METADATA_RECORD,
                            handle,
                            metadata,
                            existingRecord.materialKind(),
                            existing.subjectPublicKeyInfo(),
                            digest,
                            existingRecord.nonceFixedField(),
                            existingRecord.initialNextCounter(),
                            null,
                            null,
                            null,
                            null,
                            null,
                            null)
                    : serializer.encodeFrame(
                            sequence,
                            handle,
                            metadata,
                            existing.subjectPublicKeyInfo(),
                            digest);
            appendFrame(channel, frame);
            byHandle.put(handle, RecoveryIndexEntry.live(
                    sequence,
                    new RecoveredCustodiedKey(
                            handle,
                            existing.subjectPublicKeyInfo(),
                            metadata,
                            existing.secretCustodyContext()),
                    digest,
                    existingRecord.materialKind(),
                    existingRecord.nonceFixedField(),
                    existingRecord.initialNextCounter(),
                    existingRecord.schemaVersion()));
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
                throw new IOException(
                        "Custody recovery journal has an unrepaired trailing torn append");
            }
            Map<KeyHandle, RecoveryIndexEntry> byHandle = indexByHandle(snapshot.records());
            RecoveryIndexEntry existing = byHandle.get(handle);
            if (existing == null) {
                throw new IOException(
                        "Cannot destroy absent committed custody handle: " + handle.token());
            }
            if (snapshot.records().stream().anyMatch(
                    record -> operationId.equals(record.operationId()))) {
                throw new IOException(
                        "Destruction operation identity is already reserved");
            }
            KeyMetadata destroying = existing.recovered().metadata().beginTerminalDestruction();
            long sequence = snapshot.records().size() + 1L;
            byte[] frame = existing.schemaVersion()
                            == RecoveryIndexSerializer.TYPED_MATERIAL_SCHEMA_VERSION
                    ? serializer.encodeTypedMaterialFrame(
                            sequence,
                            RecoveryIndexSerializer.DESTROYING_RECORD,
                            handle,
                            destroying,
                            existing.materialKind(),
                            existing.recovered().subjectPublicKeyInfo(),
                            existing.materialDigest(),
                            existing.nonceFixedField(),
                            existing.initialNextCounter(),
                            operationId,
                            callerIdentity,
                            requestedAt,
                            existing.recovered().metadata().state(),
                            null,
                            null)
                    : serializer.encodeDestructionFrame(
                            sequence,
                            RecoveryIndexSerializer.DESTROYING_RECORD,
                            handle,
                            destroying,
                            existing.recovered().subjectPublicKeyInfo(),
                            existing.materialDigest(),
                            operationId,
                            callerIdentity,
                            requestedAt,
                            existing.recovered().metadata().state(),
                            null,
                            null,
                            null);
            appendFrame(channel, frame);
            RecoveryIndexEntry intent = RecoveryIndexEntry.intent(
                    sequence,
                    new RecoveredCustodiedKey(
                            handle,
                            existing.recovered().subjectPublicKeyInfo(),
                            destroying,
                            existing.recovered().secretCustodyContext()),
                    existing.materialDigest(),
                    existing.materialKind(),
                    existing.nonceFixedField(),
                    existing.initialNextCounter(),
                    existing.schemaVersion(),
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

    DestructionMaterial destructionMaterial(
            KeyHandle handle, DestructionOperationId operationId) throws IOException {
        RecoveryIndexEntry record = committed.get(handle);
        if (record == null
                || record.recovered().metadata().state() != KeyLifecycleState.DESTROYING
                || !operationId.equals(record.operationId())) {
            throw new IOException(
                    "No matching durable DESTROYING intent for handle " + handle.token());
        }
        return new DestructionMaterial(
                record.materialDigest(), record.materialKind());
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
                throw new IOException(
                        "Custody recovery journal has an unrepaired trailing torn append");
            }
            Map<KeyHandle, RecoveryIndexEntry> byHandle = indexByHandle(snapshot.records());
            RecoveryIndexEntry intent = byHandle.get(handle);
            if (intent == null
                    || intent.recovered().metadata().state() != KeyLifecycleState.DESTROYING
                    || !operationId.equals(intent.operationId())
                    || !callerIdentity.equals(intent.callerIdentity())
                    || !requestedAt.equals(intent.requestedAt())) {
                throw new IOException(
                        "Tombstone does not match the durable DESTROYING intent");
            }
            if (RecoveryIndexVerifier.readAttributesIfPresent(
                    keyPath(handle, intent.materialKind())) != null) {
                throw new IOException(
                        "Cannot commit DESTROYED while provider key material remains addressable");
            }
            KeyMetadata destroyed = intent.recovered().metadata().completeTerminalDestruction();
            long sequence = snapshot.records().size() + 1L;
            byte[] frame = intent.schemaVersion()
                            == RecoveryIndexSerializer.TYPED_MATERIAL_SCHEMA_VERSION
                    ? serializer.encodeTypedMaterialFrame(
                            sequence,
                            RecoveryIndexSerializer.TOMBSTONE_RECORD,
                            handle,
                            destroyed,
                            intent.materialKind(),
                            new byte[0],
                            new byte[0],
                            new byte[0],
                            0L,
                            operationId,
                            callerIdentity,
                            requestedAt,
                            intent.priorState(),
                            completedAt,
                            receipt)
                    : serializer.encodeDestructionFrame(
                            sequence,
                            RecoveryIndexSerializer.TOMBSTONE_RECORD,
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
            byHandle.put(handle, RecoveryIndexEntry.tombstone(
                    sequence, tombstone, intent.materialKind(), intent.schemaVersion()));
            committed.clear();
            committed.putAll(byHandle);
            return tombstone;
        } finally {
            jvmLock.unlock();
        }
    }

    // --- Internal helpers ---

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
            Files.createFile(
                    journal,
                    PosixFilePermissions.asFileAttribute(
                            RecoveryIndexVerifier.FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // The existing journal is validated below without following links.
        }
        verifier.verifyJournalBoundary();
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
        verifier.verifyJournalBoundary();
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
        List<RecoveryIndexEntry> recovered = new ArrayList<>();
        long expectedSequence = 1L;
        long committedBytes = 0L;
        Map<KeyHandle, RecoveryIndexEntry> latestByHandle = new LinkedHashMap<>();
        while (journalBytes.hasRemaining()) {
            if (journalBytes.remaining() < Integer.BYTES) {
                break; // trailing torn length prefix is not committed
            }
            journalBytes.mark();
            int frameLength = journalBytes.getInt();
            if (frameLength < RecoveryIndexSerializer.CHECKSUM_BYTES + 32
                    || frameLength > MAX_FRAME_BYTES) {
                throw new IOException(
                        "Malformed or out-of-bounds custody recovery frame length");
            }
            if (journalBytes.remaining() < frameLength) {
                break; // trailing torn frame is not committed
            }
            journalBytes.reset();
            byte[] storedFrame = new byte[Integer.BYTES + frameLength];
            journalBytes.get(storedFrame);
            RecoveryIndexEntry record =
                    serializer.decodeAndValidateFrame(storedFrame, expectedSequence);
            RecoveryIndexEntry previous =
                    latestByHandle.put(record.recovered().keyHandle(), record);
            if (previous != null) {
                verifier.validateTransitionRecord(previous, record);
            }
            recovered.add(record);
            expectedSequence++;
            committedBytes = journalBytes.position();
        }
        verifier.validateLatestMaterial(latestByHandle);
        return new JournalSnapshot(List.copyOf(recovered), committedBytes);
    }

    private FileChannel openJournal(OpenOption... requestedOptions) throws IOException {
        java.util.Set<OpenOption> options = new java.util.HashSet<>(
                Arrays.asList(requestedOptions));
        options.add(LinkOption.NOFOLLOW_LINKS);
        return FileChannel.open(journal, options);
    }

    private Path keyPath(KeyHandle handle, MaterialKind materialKind) {
        return custodyDirectory.resolve(handle.token() + materialKind.suffix());
    }

    private static Map<KeyHandle, RecoveryIndexEntry> indexByHandle(
            List<RecoveryIndexEntry> records) {
        Map<KeyHandle, RecoveryIndexEntry> result = new LinkedHashMap<>();
        for (RecoveryIndexEntry record : records) {
            result.put(record.recovered().keyHandle(), record);
        }
        return result;
    }

    // --- Internal records ---

    private record JournalSnapshot(List<RecoveryIndexEntry> records, long committedBytes) {
    }

}
