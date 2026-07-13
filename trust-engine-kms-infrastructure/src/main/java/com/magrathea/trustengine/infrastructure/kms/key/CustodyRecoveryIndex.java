package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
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
    private static final short SCHEMA_VERSION = 1;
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
    private final Map<KeyHandle, RecoveredCustodiedKey> committed = new LinkedHashMap<>();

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
        RecoveredCustodiedKey recovered = committed.get(handle);
        if (recovered == null) {
            throw new KeyCustodyFailure(
                    "No committed restricted custody recovery record for handle " + handle.token(),
                    new IOException("Committed handle is absent"));
        }
        return recovered;
    }

    List<RecoveredCustodiedKey> recoverAllCommitted() {
        return List.copyOf(committed.values());
    }

    void appendCommitted(
            KeyHandle handle,
            KeyMetadata metadata,
            byte[] subjectPublicKeyInfo,
            byte[] privateKey) throws IOException, GeneralSecurityException {
        Objects.requireNonNull(handle, "handle");
        Objects.requireNonNull(metadata, "metadata");
        validateKeyIdentity(metadata.algorithm(), privateKey, subjectPublicKeyInfo);
        jvmLock.lock();
        try (FileChannel channel = openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            JournalSnapshot snapshot = parseAndValidate(channel);
            if (snapshot.committedBytes() != channel.size()) {
                throw new IOException("Custody recovery journal has an unrepaired trailing torn append");
            }
            List<RecoveredCustodiedKey> current = snapshot.records();
            Map<KeyHandle, RecoveredCustodiedKey> byHandle = indexByHandle(current);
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
            byHandle.put(handle, recovered);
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
            List<RecoveredCustodiedKey> current = snapshot.records();
            Map<KeyHandle, RecoveredCustodiedKey> byHandle = indexByHandle(current);
            RecoveredCustodiedKey existing = byHandle.get(handle);
            if (existing == null) {
                throw new IOException("Cannot transition absent committed custody handle: " + handle.token());
            }
            KeyMetadata expected = expectedTransition(existing.metadata());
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
            byHandle.put(handle, new RecoveredCustodiedKey(
                    handle, existing.subjectPublicKeyInfo(), metadata));
            committed.clear();
            committed.putAll(byHandle);
        } finally {
            jvmLock.unlock();
        }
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
        List<RecoveredCustodiedKey> recovered = new ArrayList<>();
        long expectedSequence = 1L;
        long committedBytes = 0L;
        Map<KeyHandle, RecoveredCustodiedKey> latestByHandle = new LinkedHashMap<>();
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
            RecoveredCustodiedKey record = decodeAndValidateFrame(storedFrame, expectedSequence);
            RecoveredCustodiedKey previous = latestByHandle.put(record.keyHandle(), record);
            if (previous != null) {
                validateTransitionRecord(previous, record);
            }
            recovered.add(record);
            expectedSequence++;
            committedBytes = journalBytes.position();
        }
        return new JournalSnapshot(List.copyOf(recovered), committedBytes);
    }

    private RecoveredCustodiedKey decodeAndValidateFrame(byte[] storedFrame, long expectedSequence)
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
            if (input.readShort() != SCHEMA_VERSION) {
                throw new IOException("Unsupported custody recovery schema version");
            }
            long sequence = input.readLong();
            if (sequence != expectedSequence) {
                throw new IOException("Nonconsecutive custody recovery commit sequence");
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
            long epochSecond = input.readLong();
            int nano = input.readInt();
            Instant createdAt;
            try {
                createdAt = Instant.ofEpochSecond(epochSecond, nano);
            } catch (RuntimeException invalidInstant) {
                throw new IOException("Invalid custody recovery creation instant", invalidInstant);
            }
            byte[] spki = readBytes(input, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            String digestTag = readString(input, MAX_TOKEN_BYTES, "private-key digest tag");
            if (!PRIVATE_KEY_DIGEST_TAG.equals(digestTag)) {
                throw new IOException("Unsupported private-key digest tag");
            }
            byte[] privateKeyDigest = readBytes(input, CHECKSUM_BYTES, "private-key digest");
            if (privateKeyDigest.length != CHECKSUM_BYTES || input.available() != 0) {
                throw new IOException("Malformed custody recovery record payload");
            }
            KeyHandle handle = new KeyHandle(handleToken);
            KeyMetadata metadata = new KeyMetadata(
                    algorithm, Set.copyOf(orderedUsages), label, state, origin, createdAt);
            byte[] privateKey = readAndValidatePrivateKeyFile(handle, privateKeyDigest);
            try {
                validateKeyIdentity(algorithm, privateKey, spki);
            } catch (GeneralSecurityException failure) {
                throw new IOException("Custody recovery key identity validation failed", failure);
            }
            return new RecoveredCustodiedKey(handle, spki, metadata);
        } catch (EOFException truncated) {
            throw new IOException("Malformed complete custody recovery record", truncated);
        }
    }

    private void validateTransitionRecord(
            RecoveredCustodiedKey previous, RecoveredCustodiedKey current) throws IOException {
        if (!Arrays.equals(previous.subjectPublicKeyInfo(), current.subjectPublicKeyInfo())) {
            throw new IOException("Custody metadata transition changed the committed public-key identity");
        }
        if (!expectedTransition(previous.metadata()).equals(current.metadata())) {
            throw new IOException("Custody recovery journal contains an illegal metadata transition");
        }
    }

    private static KeyMetadata expectedTransition(KeyMetadata metadata) throws IOException {
        if (metadata.state() == KeyLifecycleState.PENDING_AUDIT) {
            try {
                return metadata.completeAuditBackedActivation();
            } catch (RuntimeException rejected) {
                throw new IOException("Custody recovery journal transition source is not activatable", rejected);
            }
        }
        if (metadata.state() == KeyLifecycleState.ENABLED) {
            try {
                return metadata.completeOperatorDisable();
            } catch (RuntimeException rejected) {
                throw new IOException("Custody recovery journal transition source is not disableable", rejected);
            }
        }
        throw new IOException("Custody recovery journal transition source has no approved transition");
    }

    private byte[] readAndValidatePrivateKeyFile(KeyHandle handle, byte[] expectedDigest) throws IOException {
        byte[] privateKey = readPrivateKeyFile(handle);
        if (!MessageDigest.isEqual(expectedDigest, sha256(privateKey))) {
            throw new IOException("Committed custody private-key digest mismatch");
        }
        return privateKey;
    }

    private byte[] readPrivateKeyFile(KeyHandle handle) throws IOException {
        Path keyPath = custodyDirectory.resolve(handle.token() + ".pk8");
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
            body.writeShort(SCHEMA_VERSION);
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

    private static Map<KeyHandle, RecoveredCustodiedKey> indexByHandle(List<RecoveredCustodiedKey> records) {
        Map<KeyHandle, RecoveredCustodiedKey> result = new LinkedHashMap<>();
        for (RecoveredCustodiedKey record : records) {
            result.put(record.keyHandle(), record);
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

    private record JournalSnapshot(List<RecoveredCustodiedKey> records, long committedBytes) {
    }

}
