package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.destruction.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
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
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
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
    static final short TYPED_MATERIAL_SCHEMA_VERSION = 3;
    static final byte LIVE_OR_METADATA_RECORD = 0;
    static final byte DESTROYING_RECORD = 1;
    static final byte TOMBSTONE_RECORD = 2;
    private static final int CHECKSUM_BYTES = 32;
    private static final int MAX_HANDLE_BYTES = 255;
    private static final int MAX_LABEL_BYTES = 4096;
    private static final int MAX_TOKEN_BYTES = 64;
    private static final int MAX_SPKI_BYTES = 8192;
    private static final long MAX_PRIVATE_KEY_BYTES = 16 * 1024L;
    private static final String PRIVATE_KEY_DIGEST_TAG = "SHA-256";
    static final String TYPED_MATERIAL_DIGEST_TAG = "SHA-256";
    static final String ASYMMETRIC_PKCS8_TOKEN = "ASYMMETRIC_PKCS8";
    static final String RAW_AES_256_TOKEN = "RAW_AES_256";
    private static final byte[] CORRESPONDENCE_CHALLENGE =
            "magrathea-restricted-custody-recovery-v1".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern SAFE_HANDLE = Pattern.compile("[A-Za-z0-9_-]{1,255}");
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final Map<Path, ReentrantLock> JVM_LOCKS = new ConcurrentHashMap<>();

    private final Path custodyDirectory;
    private final Path journal;
    private final UserPrincipal expectedOwner;
    private final boolean rawSecretMaterialAcknowledged;
    private final CustodyPublicationDurability durability;
    private final RecoveryIndexDurability indexDurability;
    private final ReentrantLock jvmLock;
    private final List<ComponentIdentity> admittedPathComponents;
    private final LinuxNoFollowFileDescriptor.ObjectIdentity admittedDirectoryIdentity;
    private final Map<KeyHandle, JournalRecord> committed = new LinkedHashMap<>();
    private final Map<KeyHandle, MaterialFileIdentity> admittedMaterialIdentities =
            new LinkedHashMap<>();

    CustodyRecoveryIndex(
            Path custodyDirectory,
            UserPrincipal expectedOwner,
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
        this.admittedPathComponents = capturePathComponentIdentities(this.custodyDirectory);
        this.admittedDirectoryIdentity = LinuxNoFollowFileDescriptor
                .pathnameIdentity(this.custodyDirectory)
                .objectIdentity();
        verifyCustodyDirectoryBoundary();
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

    byte[] loadCommittedRawAes256(KeyHandle handle) throws IOException {
        KeyHandle exactHandle = Objects.requireNonNull(handle, "handle");
        jvmLock.lock();
        try {
            JournalRecord record = committed.get(exactHandle);
            if (record == null
                    || !exactHandle.equals(record.recovered().keyHandle())
                    || record.schemaVersion() != TYPED_MATERIAL_SCHEMA_VERSION
                    || record.materialKind() != MaterialKind.RAW_AES_256
                    || record.recovered().metadata().algorithm() != KmsKeyAlgorithm.AES_256
                    || record.recovered().subjectPublicKeyInfo().length != 0
                    || record.recovered().secretCustodyContext().isEmpty()) {
                throw new IOException("Committed raw AES-256 custody identity is unavailable");
            }
            return readAndValidateMaterialFile(
                    exactHandle, record.materialKind(), record.privateKeyDigest());
        } finally {
            jvmLock.unlock();
        }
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
        MaterialFileIdentity publishedIdentity =
                materialIdentity(keyPath(handle, MaterialKind.ASYMMETRIC_PKCS8));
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
            byte[] digest = sha256(privateKey);
            byte[] frame = encodeTypedMaterialFrame(
                    sequence,
                    LIVE_OR_METADATA_RECORD,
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
            byHandle.put(handle, JournalRecord.live(
                    sequence,
                    recovered,
                    digest,
                    MaterialKind.ASYMMETRIC_PKCS8,
                    new byte[0],
                    0L,
                    TYPED_MATERIAL_SCHEMA_VERSION));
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
        validateMaterialIdentity(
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
        validateMaterialIdentity(
                MaterialKind.RAW_AES_256,
                metadata.algorithm(),
                secretKey,
                new byte[0],
                nonceFixedField,
                initialNextCounter);
        MaterialFileIdentity publishedIdentity =
                materialIdentity(keyPath(handle, MaterialKind.RAW_AES_256));
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException("Custody recovery journal has an unrepaired trailing torn append");
            }
            Map<KeyHandle, JournalRecord> byHandle = indexByHandle(snapshot.records());
            if (byHandle.containsKey(handle)) {
                throw new IOException("Duplicate committed custody handle: " + handle.token());
            }
            long sequence = snapshot.records().size() + 1L;
            byte[] digest = sha256(secretKey);
            byte[] frame = encodeTypedMaterialFrame(
                    sequence,
                    LIVE_OR_METADATA_RECORD,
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
                            new NonceFixedField(nonceFixedField), initialNextCounter)));
            byHandle.put(handle, JournalRecord.live(
                    sequence,
                    recovered,
                    digest,
                    MaterialKind.RAW_AES_256,
                    nonceFixedField,
                    initialNextCounter,
                    TYPED_MATERIAL_SCHEMA_VERSION));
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
            byte[] material = readMaterialFile(handle, existingRecord.materialKind());
            validateMaterialIdentity(
                    existingRecord.materialKind(),
                    metadata.algorithm(),
                    material,
                    existing.subjectPublicKeyInfo(),
                    existingRecord.nonceFixedField(),
                    existingRecord.initialNextCounter());
            long sequence = current.size() + 1L;
            byte[] digest = sha256(material);
            byte[] frame = existingRecord.schemaVersion() == TYPED_MATERIAL_SCHEMA_VERSION
                    ? encodeTypedMaterialFrame(
                            sequence,
                            LIVE_OR_METADATA_RECORD,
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
                    : encodeFrame(
                            sequence, handle, metadata, existing.subjectPublicKeyInfo(), digest);
            long size = channel.size();
            if (size + frame.length > MAX_JOURNAL_BYTES) {
                throw new IOException("Custody recovery journal size limit exceeded");
            }
            channel.position(size);
            indexDurability.appendAndForce(channel, frame);
            byHandle.put(handle, JournalRecord.live(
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
            byte[] frame = existing.schemaVersion() == TYPED_MATERIAL_SCHEMA_VERSION
                    ? encodeTypedMaterialFrame(
                            sequence,
                            DESTROYING_RECORD,
                            handle,
                            destroying,
                            existing.materialKind(),
                            existing.recovered().subjectPublicKeyInfo(),
                            existing.privateKeyDigest(),
                            existing.nonceFixedField(),
                            existing.initialNextCounter(),
                            operationId,
                            callerIdentity,
                            requestedAt,
                            existing.recovered().metadata().state(),
                            null,
                            null)
                    : encodeDestructionFrame(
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
                    new RecoveredCustodiedKey(
                            handle,
                            existing.recovered().subjectPublicKeyInfo(),
                            destroying,
                            existing.recovered().secretCustodyContext()),
                    existing.privateKeyDigest(),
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

    DestructionMaterial destructionMaterial(KeyHandle handle, DestructionOperationId operationId) throws IOException {
        JournalRecord record = committed.get(handle);
        if (record == null
                || record.recovered().metadata().state() != KeyLifecycleState.DESTROYING
                || !operationId.equals(record.operationId())) {
            throw new IOException("No matching durable DESTROYING intent for handle " + handle.token());
        }
        return new DestructionMaterial(record.privateKeyDigest(), record.materialKind());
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
            if (readAttributesIfPresent(keyPath(handle, intent.materialKind())) != null) {
                throw new IOException("Cannot commit DESTROYED while provider key material remains addressable");
            }
            KeyMetadata destroyed = intent.recovered().metadata().completeTerminalDestruction();
            long sequence = snapshot.records().size() + 1L;
            byte[] frame = intent.schemaVersion() == TYPED_MATERIAL_SCHEMA_VERSION
                    ? encodeTypedMaterialFrame(
                            sequence,
                            TOMBSTONE_RECORD,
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
                    : encodeDestructionFrame(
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
            byHandle.put(handle, JournalRecord.tombstone(
                    sequence, tombstone, intent.materialKind(), intent.schemaVersion()));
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
            if (schemaVersion != LEGACY_SCHEMA_VERSION
                    && schemaVersion != DESTRUCTION_SCHEMA_VERSION
                    && schemaVersion != TYPED_MATERIAL_SCHEMA_VERSION) {
                throw new IOException("Unsupported custody recovery schema version");
            }
            long sequence = input.readLong();
            if (sequence != expectedSequence) {
                throw new IOException("Nonconsecutive custody recovery commit sequence");
            }
            byte recordType = schemaVersion == LEGACY_SCHEMA_VERSION
                    ? LIVE_OR_METADATA_RECORD
                    : input.readByte();
            MaterialKind materialKind = schemaVersion == TYPED_MATERIAL_SCHEMA_VERSION
                    ? MaterialKind.fromExactAsciiToken(readAsciiString(
                            input, MAX_TOKEN_BYTES, "material kind"))
                    : MaterialKind.ASYMMETRIC_PKCS8;
            if (materialKind == MaterialKind.RAW_AES_256 && !rawSecretMaterialAcknowledged) {
                throw PlaintextCustodyConfigurationFailure.missingAcknowledgement(
                        PlainFileKeyStoreConfiguration
                                .PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY);
            }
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
                return JournalRecord.live(
                        sequence,
                        recovered,
                        privateKeyDigest,
                        materialKind,
                        new byte[0],
                        0L,
                        LEGACY_SCHEMA_VERSION);
            }

            byte[] nonceFixedField = new byte[0];
            long initialNextCounter = 0L;
            if (schemaVersion == TYPED_MATERIAL_SCHEMA_VERSION) {
                int nonceFixedFieldLength = input.readInt();
                if (nonceFixedFieldLength < 0 || nonceFixedFieldLength > 8) {
                    throw new IOException("Typed custody nonce fixedField length is invalid");
                }
                nonceFixedField = input.readNBytes(nonceFixedFieldLength);
                if (nonceFixedField.length != nonceFixedFieldLength) {
                    throw new EOFException("Truncated typed custody nonce fixedField");
                }
                initialNextCounter = input.readLong();
                if (recordType == LIVE_OR_METADATA_RECORD) {
                    if (!TYPED_MATERIAL_DIGEST_TAG.equals(digestTag)
                            || privateKeyDigest.length != CHECKSUM_BYTES
                            || input.available() != 0) {
                        throw new IOException("Malformed schema-3 typed custody recovery record");
                    }
                    validateTypedRecordShape(
                            materialKind,
                            algorithm,
                            spki,
                            nonceFixedField,
                            initialNextCounter);
                    RecoveredCustodiedKey typedRecovered = materialKind == MaterialKind.RAW_AES_256
                            ? new RecoveredCustodiedKey(
                                    handle,
                                    spki,
                                    metadata,
                                    Optional.of(new RecoveredSecretCustodyContext(
                                            new NonceFixedField(nonceFixedField), initialNextCounter)))
                            : recovered;
                    return JournalRecord.live(
                            sequence,
                            typedRecovered,
                            privateKeyDigest,
                            materialKind,
                            nonceFixedField,
                            initialNextCounter,
                            TYPED_MATERIAL_SCHEMA_VERSION);
                }
                if (recordType == DESTROYING_RECORD) {
                    if (state != KeyLifecycleState.DESTROYING
                            || !TYPED_MATERIAL_DIGEST_TAG.equals(digestTag)
                            || privateKeyDigest.length != CHECKSUM_BYTES) {
                        throw new IOException("Malformed schema-3 DESTROYING recovery record");
                    }
                    validateTypedRecordShape(
                            materialKind,
                            algorithm,
                            spki,
                            nonceFixedField,
                            initialNextCounter);
                    if (materialKind == MaterialKind.RAW_AES_256) {
                        recovered = new RecoveredCustodiedKey(
                                handle,
                                spki,
                                metadata,
                                Optional.of(new RecoveredSecretCustodyContext(
                                        new NonceFixedField(nonceFixedField), initialNextCounter)));
                    }
                } else if (recordType == TOMBSTONE_RECORD) {
                    validateTypedTombstoneShape(
                            materialKind,
                            algorithm,
                            state,
                            spki,
                            digestTag,
                            privateKeyDigest,
                            nonceFixedField,
                            initialNextCounter);
                } else {
                    throw new IOException("Unknown schema-3 custody record type");
                }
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
            if (recordType == DESTROYING_RECORD) {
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
                        materialKind,
                        nonceFixedField,
                        initialNextCounter,
                        schemaVersion,
                        operationId,
                        callerIdentity,
                        requestedAt,
                        priorState);
            }
            if (recordType != TOMBSTONE_RECORD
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
            return JournalRecord.tombstone(
                    sequence,
                    new KeyDestructionTombstone(
                            handle,
                            operationId,
                            callerIdentity,
                            requestedAt,
                            completedAt,
                            priorState,
                            metadata,
                            providerIdentity,
                            assuranceScope),
                    materialKind,
                    schemaVersion);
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
                && (!Arrays.equals(
                                previous.recovered().subjectPublicKeyInfo(),
                                current.recovered().subjectPublicKeyInfo())
                        || previous.materialKind() != current.materialKind()
                        || !Arrays.equals(previous.nonceFixedField(), current.nonceFixedField())
                        || previous.initialNextCounter() != current.initialNextCounter())) {
            throw new IOException("Custody metadata transition changed the committed material identity");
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
            Path materialPath = keyPath(handle, record.materialKind());
            if (state == KeyLifecycleState.DESTROYED) {
                if (readAttributesIfPresent(materialPath) != null) {
                    throw new IOException("Destroyed handle still has addressable custody material");
                }
                admittedMaterialIdentities.remove(handle);
                continue;
            }
            if (state == KeyLifecycleState.DESTROYING
                    && readAttributesIfPresent(materialPath) == null) {
                continue;
            }
            MaterialFileIdentity identity = materialIdentity(materialPath);
            MaterialFileIdentity admitted = admittedMaterialIdentities.get(handle);
            if (admitted != null && !admitted.equals(identity)) {
                throw new IOException("Committed custody material identity differs from admitted recovery identity");
            }
            byte[] material = readAndValidateMaterialFile(
                    handle, record.materialKind(), record.privateKeyDigest());
            try {
                validateMaterialIdentity(
                        record.materialKind(),
                        record.recovered().metadata().algorithm(),
                        material,
                        record.recovered().subjectPublicKeyInfo(),
                        record.nonceFixedField(),
                        record.initialNextCounter());
            } catch (GeneralSecurityException failure) {
                throw new IOException("Custody recovery key identity validation failed", failure);
            } finally {
                Arrays.fill(material, (byte) 0);
            }
            MaterialFileIdentity validatedIdentity = materialIdentity(materialPath);
            if (!identity.equals(validatedIdentity)) {
                throw new IOException("Committed custody material identity changed during validation");
            }
            admittedMaterialIdentities.putIfAbsent(handle, identity);
        }
    }

    private byte[] readAndValidateMaterialFile(
            KeyHandle handle, MaterialKind materialKind, byte[] expectedDigest) throws IOException {
        byte[] material = readMaterialFile(handle, materialKind);
        if (!MessageDigest.isEqual(expectedDigest, sha256(material))) {
            Arrays.fill(material, (byte) 0);
            throw new IOException("Committed custody material tagged digest mismatch");
        }
        return material;
    }

    private byte[] readPrivateKeyFile(KeyHandle handle) throws IOException {
        return readMaterialFile(handle, MaterialKind.ASYMMETRIC_PKCS8);
    }

    private byte[] readMaterialFile(KeyHandle handle, MaterialKind materialKind) throws IOException {
        verifyCustodyDirectoryBoundary();
        Path keyPath = keyPath(handle, materialKind);
        MaterialFileIdentity admittedIdentity = admittedMaterialIdentities.get(handle);
        MaterialFileIdentity before = materialIdentity(keyPath);
        if (admittedIdentity != null && !admittedIdentity.equals(before)) {
            throw new IOException("Committed custody material identity differs from admitted recovery identity");
        }
        long maximumSize = materialKind == MaterialKind.RAW_AES_256 ? 32L : MAX_PRIVATE_KEY_BYTES;
        if (before.identity().size() < 1 || before.identity().size() > maximumSize) {
            throw new IOException("Committed custody material file exceeds its bounded size");
        }

        ByteBuffer bounded = ByteBuffer.allocate(Math.toIntExact(maximumSize + 1L));
        try {
            try (FileChannel descriptor = LinuxNoFollowFileDescriptor.open(
                    keyPath, StandardOpenOption.READ)) {
                while (bounded.hasRemaining()) {
                    int read = descriptor.read(bounded);
                    if (read < 0) {
                        break;
                    }
                }
            }

            verifyCustodyDirectoryBoundary();
            MaterialFileIdentity after = materialIdentity(keyPath);
            if (!before.equals(after)
                    || (admittedIdentity != null && !admittedIdentity.equals(after))) {
                throw new IOException("Committed custody material identity changed during descriptor read");
            }
            int bytesRead = bounded.position();
            if (bytesRead != before.identity().size()
                    || (materialKind == MaterialKind.RAW_AES_256 && bytesRead != 32)) {
                throw new IOException("RAW_AES_256 custody material must be exactly 32 stable bytes");
            }
            admittedMaterialIdentities.putIfAbsent(handle, before);
            return Arrays.copyOf(bounded.array(), bytesRead);
        } finally {
            Arrays.fill(bounded.array(), (byte) 0);
        }
    }

    private MaterialFileIdentity materialIdentity(Path path) throws IOException {
        verifyCustodyDirectoryBoundary();
        LinuxNoFollowFileDescriptor.Identity identity =
                LinuxNoFollowFileDescriptor.pathnameIdentity(path);
        LinuxNoFollowFileDescriptor.Identity directoryIdentity =
                LinuxNoFollowFileDescriptor.pathnameIdentity(custodyDirectory);
        if (!identity.regularFile()
                || identity.linkCount() != 1L
                || !identity.owner().equals(expectedOwner)
                || !identity.permissions().equals(FILE_PERMISSIONS)
                || identity.device() != directoryIdentity.device()) {
            throw new IOException("Committed custody material violates its bounded owner-only identity");
        }
        rejectAccessGrantingAcl(path);
        return new MaterialFileIdentity(identity);
    }

    private void verifyCustodyDirectoryBoundary() throws IOException {
        if (!custodyDirectory.equals(custodyDirectory.toRealPath())) {
            throw new IOException("Custody directory has a non-canonical alias");
        }
        for (ComponentIdentity admitted : admittedPathComponents) {
            if (Files.isSymbolicLink(admitted.path())) {
                throw new IOException("Custody path contains a symbolic-link component");
            }
            LinuxNoFollowFileDescriptor.ObjectIdentity current = LinuxNoFollowFileDescriptor
                    .pathnameIdentity(admitted.path())
                    .objectIdentity();
            if (!admitted.identity().equals(current)) {
                throw new IOException("Custody path component identity changed");
            }
        }
        LinuxNoFollowFileDescriptor.Identity directory =
                LinuxNoFollowFileDescriptor.pathnameIdentity(custodyDirectory);
        if (!directory.directory()
                || !directory.owner().equals(expectedOwner)
                || !directory.permissions().equals(DIRECTORY_PERMISSIONS)
                || !admittedDirectoryIdentity.equals(directory.objectIdentity())) {
            throw new IOException("Custody directory is not the admitted owner-only directory");
        }
        rejectAccessGrantingAcl(custodyDirectory);
    }

    private static List<ComponentIdentity> capturePathComponentIdentities(Path path)
            throws IOException {
        List<ComponentIdentity> identities = new ArrayList<>();
        Path current = path.getRoot();
        identities.add(new ComponentIdentity(
                current,
                LinuxNoFollowFileDescriptor.pathnameIdentity(current).objectIdentity()));
        for (Path component : path) {
            current = current.resolve(component);
            if (Files.isSymbolicLink(current)) {
                throw new IOException("Custody path contains a symbolic-link component");
            }
            identities.add(new ComponentIdentity(
                    current,
                    LinuxNoFollowFileDescriptor.pathnameIdentity(current).objectIdentity()));
        }
        return List.copyOf(identities);
    }

    private void rejectAccessGrantingAcl(Path path) throws IOException {
        AclFileAttributeView acl = Files.getFileAttributeView(
                path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            return;
        }
        for (AclEntry entry : acl.getAcl()) {
            if (!entry.principal().equals(expectedOwner)
                    && !entry.permissions().isEmpty()
                    && entry.type() == java.nio.file.attribute.AclEntryType.ALLOW) {
                throw new IOException("Committed custody material has an access-granting ACL");
            }
        }
    }

    private Path keyPath(KeyHandle handle, MaterialKind materialKind) {
        return custodyDirectory.resolve(handle.token() + materialKind.suffix());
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

    private static void validateMaterialIdentity(
            MaterialKind materialKind,
            KmsKeyAlgorithm algorithm,
            byte[] materialBytes,
            byte[] subjectPublicKeyInfo,
            byte[] nonceFixedField,
            long initialNextCounter) throws GeneralSecurityException, IOException {
        validateTypedRecordShape(
                materialKind, algorithm, subjectPublicKeyInfo, nonceFixedField, initialNextCounter);
        if (materialKind == MaterialKind.RAW_AES_256) {
            if (materialBytes.length != 32) {
                throw new IOException("RAW_AES_256 material must be exactly 32 bytes");
            }
            return;
        }
        validateKeyIdentity(algorithm, materialBytes, subjectPublicKeyInfo);
    }

    private static void validateTypedRecordShape(
            MaterialKind materialKind,
            KmsKeyAlgorithm algorithm,
            byte[] subjectPublicKeyInfo,
            byte[] nonceFixedField,
            long initialNextCounter) throws IOException {
        if (materialKind == MaterialKind.RAW_AES_256) {
            if (algorithm != KmsKeyAlgorithm.AES_256
                    || subjectPublicKeyInfo.length != 0
                    || nonceFixedField.length != 8
                    || initialNextCounter != 0L) {
                throw new IOException("RAW_AES_256 typed custody shape is invalid");
            }
            return;
        }
        if (algorithm != KmsKeyAlgorithm.EC_P256
                || subjectPublicKeyInfo.length == 0
                || nonceFixedField.length != 0
                || initialNextCounter != 0L) {
            throw new IOException("ASYMMETRIC_PKCS8 typed custody shape is invalid");
        }
    }

    private static void validateTypedTombstoneShape(
            MaterialKind materialKind,
            KmsKeyAlgorithm algorithm,
            KeyLifecycleState state,
            byte[] subjectPublicKeyInfo,
            String digestTag,
            byte[] materialDigest,
            byte[] nonceFixedField,
            long initialNextCounter) throws IOException {
        boolean algorithmMatchesKind = materialKind == MaterialKind.RAW_AES_256
                ? algorithm == KmsKeyAlgorithm.AES_256
                : algorithm == KmsKeyAlgorithm.EC_P256;
        if (!algorithmMatchesKind
                || state != KeyLifecycleState.DESTROYED
                || subjectPublicKeyInfo.length != 0
                || !digestTag.isEmpty()
                || materialDigest.length != 0
                || nonceFixedField.length != 0
                || initialNextCounter != 0L) {
            throw new IOException("Schema-3 typed custody tombstone shape is invalid");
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

    private static byte[] encodeTypedMaterialFrame(
            long sequence,
            byte recordType,
            KeyHandle handle,
            KeyMetadata metadata,
            MaterialKind materialKind,
            byte[] subjectPublicKeyInfo,
            byte[] materialDigest,
            byte[] nonceFixedField,
            long initialNextCounter,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            KeyLifecycleState priorState,
            Instant completedAt,
            KeyMaterialDestructionReceipt receipt) throws IOException {
        if (!SAFE_HANDLE.matcher(handle.token()).matches()) {
            throw new IOException("Unsafe custody handle cannot be committed");
        }
        if (recordType == LIVE_OR_METADATA_RECORD || recordType == DESTROYING_RECORD) {
            validateTypedRecordShape(
                    materialKind,
                    metadata.algorithm(),
                    subjectPublicKeyInfo,
                    nonceFixedField,
                    initialNextCounter);
        } else if (recordType == TOMBSTONE_RECORD) {
            validateTypedTombstoneShape(
                    materialKind,
                    metadata.algorithm(),
                    metadata.state(),
                    subjectPublicKeyInfo,
                    "",
                    materialDigest,
                    nonceFixedField,
                    initialNextCounter);
        } else {
            throw new IOException("Unsupported schema-3 custody record type");
        }
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeInt(MAGIC);
            body.writeShort(TYPED_MATERIAL_SCHEMA_VERSION);
            body.writeLong(sequence);
            body.writeByte(recordType);
            writeAsciiString(body, materialKind.token(), MAX_TOKEN_BYTES, "material kind");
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
            writeInstant(body, metadata.createdAt());
            writeBytes(body, subjectPublicKeyInfo, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            writeString(
                    body,
                    recordType == TOMBSTONE_RECORD ? "" : TYPED_MATERIAL_DIGEST_TAG,
                    MAX_TOKEN_BYTES,
                    "material digest tag");
            writeBytes(body, materialDigest, CHECKSUM_BYTES, "material digest");
            body.writeInt(nonceFixedField.length);
            body.write(nonceFixedField);
            body.writeLong(initialNextCounter);
            if (recordType != LIVE_OR_METADATA_RECORD) {
                writeString(body, operationId.token(), MAX_HANDLE_BYTES, "destruction operation identity");
                writeString(body, callerIdentity, MAX_LABEL_BYTES, "destruction caller identity");
                writeInstant(body, requestedAt);
                writeString(body, priorState.wireToken(), MAX_TOKEN_BYTES, "prior lifecycle state");
            }
            if (recordType == TOMBSTONE_RECORD) {
                writeInstant(body, completedAt);
                writeString(body, receipt.providerIdentity(), MAX_LABEL_BYTES, "custody provider identity");
                writeString(body, receipt.assuranceScope(), MAX_LABEL_BYTES, "destruction assurance scope");
            }
        }
        int frameLength = bodyBytes.size() + CHECKSUM_BYTES;
        if (frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Custody typed-material recovery frame size limit exceeded");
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

    private static void writeAsciiString(
            DataOutputStream output, String value, int maximumBytes, String role) throws IOException {
        byte[] ascii = value.getBytes(StandardCharsets.US_ASCII);
        if (!value.equals(new String(ascii, StandardCharsets.US_ASCII))) {
            throw new IOException("Custody recovery " + role + " is not strict ASCII");
        }
        writeBytes(output, ascii, maximumBytes, role);
    }

    private static String readAsciiString(
            DataInputStream input, int maximumBytes, String role) throws IOException {
        byte[] value = readBytes(input, maximumBytes, role);
        for (byte character : value) {
            if ((character & 0x80) != 0) {
                throw new IOException("Custody recovery " + role + " is not strict ASCII");
            }
        }
        return new String(value, StandardCharsets.US_ASCII);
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

    enum MaterialKind {
        ASYMMETRIC_PKCS8(ASYMMETRIC_PKCS8_TOKEN, ".pk8"),
        RAW_AES_256(RAW_AES_256_TOKEN, ".aes256");

        private final String token;
        private final String suffix;

        MaterialKind(String token, String suffix) {
            this.token = token;
            this.suffix = suffix;
        }

        String token() {
            return token;
        }

        String suffix() {
            return suffix;
        }

        static MaterialKind fromExactAsciiToken(String token) throws IOException {
            for (MaterialKind kind : values()) {
                if (kind.token.equals(token)) {
                    return kind;
                }
            }
            throw new IOException("Unknown schema-3 custody material kind");
        }
    }

    record DestructionMaterial(byte[] materialDigest, MaterialKind materialKind) {
        DestructionMaterial {
            materialDigest = materialDigest.clone();
        }

        @Override
        public byte[] materialDigest() {
            return materialDigest.clone();
        }
    }

    private record JournalRecord(
            long sequence,
            RecoveredCustodiedKey recovered,
            byte[] privateKeyDigest,
            MaterialKind materialKind,
            byte[] nonceFixedField,
            long initialNextCounter,
            short schemaVersion,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            KeyLifecycleState priorState,
            KeyDestructionTombstone tombstone) {
        private JournalRecord {
            privateKeyDigest = privateKeyDigest.clone();
            nonceFixedField = nonceFixedField.clone();
        }

        @Override
        public byte[] privateKeyDigest() {
            return privateKeyDigest.clone();
        }

        @Override
        public byte[] nonceFixedField() {
            return nonceFixedField.clone();
        }

        private static JournalRecord live(
                long sequence,
                RecoveredCustodiedKey recovered,
                byte[] privateKeyDigest,
                MaterialKind materialKind,
                byte[] nonceFixedField,
                long initialNextCounter,
                short schemaVersion) {
            return new JournalRecord(
                    sequence,
                    recovered,
                    privateKeyDigest,
                    materialKind,
                    nonceFixedField,
                    initialNextCounter,
                    schemaVersion,
                    null,
                    null,
                    null,
                    null,
                    null);
        }

        private static JournalRecord intent(
                long sequence,
                RecoveredCustodiedKey recovered,
                byte[] materialDigest,
                MaterialKind materialKind,
                byte[] nonceFixedField,
                long initialNextCounter,
                short schemaVersion,
                DestructionOperationId operationId,
                String callerIdentity,
                Instant requestedAt,
                KeyLifecycleState priorState) {
            return new JournalRecord(
                    sequence,
                    recovered,
                    materialDigest,
                    materialKind,
                    nonceFixedField,
                    initialNextCounter,
                    schemaVersion,
                    operationId,
                    callerIdentity,
                    requestedAt,
                    priorState,
                    null);
        }

        private static JournalRecord tombstone(
                long sequence,
                KeyDestructionTombstone tombstone,
                MaterialKind materialKind,
                short schemaVersion) {
            return new JournalRecord(
                    sequence,
                    new RecoveredCustodiedKey(
                            tombstone.keyHandle(), new byte[0], tombstone.metadata()),
                    new byte[0],
                    materialKind,
                    new byte[0],
                    0L,
                    schemaVersion,
                    tombstone.operationId(),
                    tombstone.callerIdentity(),
                    tombstone.requestedAt(),
                    tombstone.priorState(),
                    tombstone);
        }
    }

    private record MaterialFileIdentity(LinuxNoFollowFileDescriptor.Identity identity) {
    }

    private record ComponentIdentity(
            Path path, LinuxNoFollowFileDescriptor.ObjectIdentity identity) {
    }

    private record JournalSnapshot(List<JournalRecord> records, long committedBytes) {
    }

}
