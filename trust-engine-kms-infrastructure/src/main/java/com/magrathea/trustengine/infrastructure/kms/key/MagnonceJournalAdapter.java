package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.key.NonceReservationPort;
import com.magrathea.trustengine.application.kms.key.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.kms.encryption.NonceHighWater;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Append-only MAGNONCE-v1 durable high-water journal for one local cooperating host.
 *
 * <p>A per-journal JVM mutex and an exclusive file lock serialize complete validation, recovery
 * force, append, and transition force. Invalid or partial physical evidence is never repaired,
 * truncated, rewritten, or scanned past. This adapter claims neither distributed locking nor
 * WORM/tamper resistance.</p>
 *
 * <p>Traceability: REQ-KMS-ENCRYPTION-005, ADR-0013; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class MagnonceJournalAdapter implements NonceReservationPort {
    private static final byte[] MAGIC = "MAGNONCE".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HEADER_DOMAIN =
            "MAGNONCE-HDR-V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RECORD_DOMAIN =
            "MAGNONCE-REC-V1".getBytes(StandardCharsets.US_ASCII);
    private static final int BASE_HEADER_LENGTH = 70;
    private static final int MAX_HEADER_LENGTH = 325;
    private static final int RECORD_LENGTH = 96;
    private static final long MAX_HIGH_WATER = 1L << 32;
    private static final long MAX_FILE_SIZE = 412_316_860_741L;
    private static final ConcurrentHashMap<Path, ReentrantLock> JVM_LOCKS =
            new ConcurrentHashMap<>();

    private final Path directory;
    private final NonceJournalDurability durability;

    public MagnonceJournalAdapter(Path directory) {
        this(directory, new FileChannelNonceJournalDurability());
    }

    public MagnonceJournalAdapter(Path directory, NonceJournalDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory")
                .toAbsolutePath().normalize();
        this.durability = Objects.requireNonNull(durability, "durability");
    }

    @Override
    public Reservation reserve(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        RecoveredSecretCustodyContext exactCustody =
                Objects.requireNonNull(custodyContext, "custodyContext");
        byte[] handleBytes = strictCanonicalHandleBytes(exactHandle);
        if (exactCustody.initialNextCounter() != 0L) {
            throw new EncryptionNonceAllocationFailureException();
        }
        Path journal = journalPath(exactHandle);
        Path lockPath = journal.resolveSibling(journal.getFileName() + ".lock");
        ReentrantLock mutex = JVM_LOCKS.computeIfAbsent(journal, ignored -> new ReentrantLock());
        mutex.lock();
        try {
            Files.createDirectories(directory);
            try (FileChannel lockChannel = FileChannel.open(
                            lockPath,
                            StandardOpenOption.CREATE,
                            StandardOpenOption.READ,
                            StandardOpenOption.WRITE);
                    FileLock ignored = lockChannel.lock()) {
                return reserveLocked(journal, exactHandle, handleBytes, exactCustody);
            }
        } catch (EncryptionNonceExhaustedException exhausted) {
            throw exhausted;
        } catch (EncryptionNonceAllocationFailureException failure) {
            throw failure;
        } catch (IOException | RuntimeException failure) {
            throw new EncryptionNonceAllocationFailureException(failure);
        } finally {
            mutex.unlock();
        }
    }

    public Path journalPath(KeyHandle keyHandle) {
        byte[] handleBytes = strictCanonicalHandleBytes(keyHandle);
        return directory.resolve("nonce-" + HexFormat.of().formatHex(sha256(handleBytes)) + ".v1");
    }

    /** Validates and re-forces existing complete evidence without selecting a counter. */
    public long recoverHighWater(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        RecoveredSecretCustodyContext exactCustody =
                Objects.requireNonNull(custodyContext, "custodyContext");
        if (exactCustody.initialNextCounter() != 0L) {
            throw new EncryptionNonceAllocationFailureException();
        }
        Path journal = journalPath(exactHandle);
        Path lockPath = journal.resolveSibling(journal.getFileName() + ".lock");
        ReentrantLock mutex = JVM_LOCKS.computeIfAbsent(journal, ignored -> new ReentrantLock());
        mutex.lock();
        try {
            Files.createDirectories(directory);
            try (FileChannel lockChannel = FileChannel.open(
                            lockPath,
                            StandardOpenOption.CREATE,
                            StandardOpenOption.READ,
                            StandardOpenOption.WRITE);
                    FileLock ignored = lockChannel.lock();
                    FileChannel channel = FileChannel.open(
                            journal, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
                ParsedJournal parsed = parse(
                        channel, journal, exactHandle, exactCustody);
                durability.force(channel);
                return parsed.highWater();
            }
        } catch (EncryptionNonceAllocationFailureException failure) {
            throw failure;
        } catch (IOException | RuntimeException failure) {
            throw new EncryptionNonceAllocationFailureException(failure);
        } finally {
            mutex.unlock();
        }
    }

    private Reservation reserveLocked(
            Path journal,
            KeyHandle keyHandle,
            byte[] handleBytes,
            RecoveredSecretCustodyContext custodyContext) throws IOException {
        boolean exists = Files.exists(journal);
        try (FileChannel channel = FileChannel.open(
                journal,
                StandardOpenOption.CREATE,
                StandardOpenOption.READ,
                StandardOpenOption.WRITE)) {
            if (!exists && channel.size() == 0L) {
                ByteBuffer header = buildHeader(handleBytes, custodyContext.nonceFixedField().bytes());
                channel.position(0L);
                durability.append(channel, header);
                if (channel.size() != BASE_HEADER_LENGTH + handleBytes.length) {
                    throw new EncryptionNonceAllocationFailureException();
                }
                durability.force(channel);
            }

            ParsedJournal parsed = parse(channel, journal, keyHandle, custodyContext);
            durability.force(channel);
            NonceHighWater.Reservation reservation =
                    new NonceHighWater(parsed.highWater()).reserve(custodyContext.nonceFixedField());
            ByteBuffer transition = buildRecord(
                    parsed.highWater(), reservation.nextHighWater().value(), parsed.lastChecksum());
            if (parsed.fileSize() > MAX_FILE_SIZE - RECORD_LENGTH) {
                throw new EncryptionNonceAllocationFailureException();
            }
            channel.position(parsed.fileSize());
            durability.append(channel, transition);
            durability.force(channel);
            if (channel.size() != parsed.fileSize() + RECORD_LENGTH) {
                throw new EncryptionNonceAllocationFailureException();
            }
            return new Reservation(
                    reservation.selectedCounter(),
                    reservation.nextHighWater().value(),
                    reservation.nonce());
        }
    }

    private ParsedJournal parse(
            FileChannel channel,
            Path journal,
            KeyHandle requestedHandle,
            RecoveredSecretCustodyContext custodyContext) throws IOException {
        long size = channel.size();
        if (size < BASE_HEADER_LENGTH + 1L || size > MAX_FILE_SIZE) {
            throw new EncryptionNonceAllocationFailureException();
        }
        ByteBuffer fixed = readExactly(channel, 0L, 38).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[8];
        fixed.get(magic);
        int version = Short.toUnsignedInt(fixed.getShort());
        int headerLength = Short.toUnsignedInt(fixed.getShort());
        long flags = Integer.toUnsignedLong(fixed.getInt());
        int recordLength = Short.toUnsignedInt(fixed.getShort());
        int checksumAlgorithm = Byte.toUnsignedInt(fixed.get());
        int chainAlgorithm = Byte.toUnsignedInt(fixed.get());
        int handleLength = Short.toUnsignedInt(fixed.getShort());
        byte[] fixedField = new byte[8];
        fixed.get(fixedField);
        long initialHighWater = fixed.getLong();
        if (!Arrays.equals(magic, MAGIC)
                || version != 1
                || handleLength < 1
                || handleLength > 255
                || headerLength != BASE_HEADER_LENGTH + handleLength
                || headerLength > MAX_HEADER_LENGTH
                || flags != 0L
                || recordLength != RECORD_LENGTH
                || checksumAlgorithm != 1
                || chainAlgorithm != 1
                || initialHighWater != 0L
                || !Arrays.equals(fixedField, custodyContext.nonceFixedField().bytes())
                || size < headerLength
                || (size - headerLength) % RECORD_LENGTH != 0L) {
            throw new EncryptionNonceAllocationFailureException();
        }

        ByteBuffer header = readExactly(channel, 0L, headerLength);
        byte[] headerBytes = new byte[headerLength];
        header.get(headerBytes);
        byte[] embeddedHandle = Arrays.copyOfRange(headerBytes, 38, 38 + handleLength);
        String decodedHandle = strictDecode(embeddedHandle);
        byte[] canonicalBytes = decodedHandle.getBytes(StandardCharsets.UTF_8);
        if (!Arrays.equals(embeddedHandle, canonicalBytes)
                || !new KeyHandle(decodedHandle).equals(requestedHandle)
                || !journal.equals(journalPath(new KeyHandle(decodedHandle)))) {
            throw new EncryptionNonceAllocationFailureException();
        }
        byte[] storedHeaderChecksum = Arrays.copyOfRange(
                headerBytes, headerLength - 32, headerLength);
        byte[] expectedHeaderChecksum = sha256(
                HEADER_DOMAIN, Arrays.copyOf(headerBytes, headerLength - 32));
        if (!Arrays.equals(storedHeaderChecksum, expectedHeaderChecksum)) {
            throw new EncryptionNonceAllocationFailureException();
        }

        long highWater = 0L;
        long sequence = 0L;
        byte[] previousChecksum = storedHeaderChecksum;
        for (long offset = headerLength; offset < size; offset += RECORD_LENGTH) {
            byte[] record = readBytes(channel, offset, RECORD_LENGTH);
            ByteBuffer fields = ByteBuffer.wrap(record).order(ByteOrder.BIG_ENDIAN);
            int recordVersion = Byte.toUnsignedInt(fields.get());
            int recordType = Byte.toUnsignedInt(fields.get());
            int recordFlags = Short.toUnsignedInt(fields.getShort());
            int encodedLength = Short.toUnsignedInt(fields.getShort());
            int reserved = Short.toUnsignedInt(fields.getShort());
            long encodedSequence = fields.getLong();
            long from = fields.getLong();
            long to = fields.getLong();
            byte[] encodedPrevious = new byte[32];
            fields.get(encodedPrevious);
            byte[] storedChecksum = new byte[32];
            fields.get(storedChecksum);
            byte[] expectedChecksum = sha256(RECORD_DOMAIN, Arrays.copyOf(record, 64));
            if (recordVersion != 1
                    || recordType != 1
                    || recordFlags != 0
                    || encodedLength != RECORD_LENGTH
                    || reserved != 0
                    || from < 0L
                    || from >= MAX_HIGH_WATER
                    || to < 1L
                    || to > MAX_HIGH_WATER
                    || encodedSequence != sequence + 1L
                    || encodedSequence != from + 1L
                    || from != highWater
                    || to != from + 1L
                    || !Arrays.equals(encodedPrevious, previousChecksum)
                    || !Arrays.equals(storedChecksum, expectedChecksum)) {
                throw new EncryptionNonceAllocationFailureException();
            }
            sequence = encodedSequence;
            highWater = to;
            previousChecksum = storedChecksum;
        }
        return new ParsedJournal(size, highWater, previousChecksum);
    }

    private static ByteBuffer buildHeader(byte[] handle, byte[] fixedField) {
        int headerLength = BASE_HEADER_LENGTH + handle.length;
        ByteBuffer prefix = ByteBuffer.allocate(headerLength - 32).order(ByteOrder.BIG_ENDIAN);
        prefix.put(MAGIC);
        prefix.putShort((short) 1);
        prefix.putShort((short) headerLength);
        prefix.putInt(0);
        prefix.putShort((short) RECORD_LENGTH);
        prefix.put((byte) 1);
        prefix.put((byte) 1);
        prefix.putShort((short) handle.length);
        prefix.put(fixedField);
        prefix.putLong(0L);
        prefix.put(handle);
        byte[] prefixBytes = prefix.array();
        ByteBuffer header = ByteBuffer.allocate(headerLength).order(ByteOrder.BIG_ENDIAN);
        header.put(prefixBytes);
        header.put(sha256(HEADER_DOMAIN, prefixBytes));
        return header.flip();
    }

    private static ByteBuffer buildRecord(long from, long to, byte[] previousChecksum) {
        ByteBuffer prefix = ByteBuffer.allocate(64).order(ByteOrder.BIG_ENDIAN);
        prefix.put((byte) 1);
        prefix.put((byte) 1);
        prefix.putShort((short) 0);
        prefix.putShort((short) RECORD_LENGTH);
        prefix.putShort((short) 0);
        prefix.putLong(from + 1L);
        prefix.putLong(from);
        prefix.putLong(to);
        prefix.put(previousChecksum);
        byte[] prefixBytes = prefix.array();
        ByteBuffer record = ByteBuffer.allocate(RECORD_LENGTH).order(ByteOrder.BIG_ENDIAN);
        record.put(prefixBytes);
        record.put(sha256(RECORD_DOMAIN, prefixBytes));
        return record.flip();
    }

    private static ByteBuffer readExactly(FileChannel channel, long offset, int length)
            throws IOException {
        return ByteBuffer.wrap(readBytes(channel, offset, length));
    }

    private static byte[] readBytes(FileChannel channel, long offset, int length)
            throws IOException {
        ByteBuffer bytes = ByteBuffer.allocate(length);
        long position = offset;
        while (bytes.hasRemaining()) {
            int count = channel.read(bytes, position);
            if (count < 0) {
                throw new EncryptionNonceAllocationFailureException();
            }
            if (count == 0) {
                throw new EncryptionNonceAllocationFailureException();
            }
            position += count;
        }
        return bytes.array();
    }

    private static byte[] strictCanonicalHandleBytes(KeyHandle handle) {
        Objects.requireNonNull(handle, "keyHandle");
        byte[] encoded = handle.token().getBytes(StandardCharsets.UTF_8);
        if (encoded.length < 1 || encoded.length > 255) {
            throw new EncryptionNonceAllocationFailureException();
        }
        try {
            String decoded = strictDecode(encoded);
            if (!decoded.equals(handle.token())
                    || !Arrays.equals(encoded, decoded.getBytes(StandardCharsets.UTF_8))) {
                throw new EncryptionNonceAllocationFailureException();
            }
        } catch (RuntimeException failure) {
            throw new EncryptionNonceAllocationFailureException(failure);
        }
        return encoded;
    }

    private static String strictDecode(byte[] bytes) {
        try {
            CharBuffer decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return decoded.toString();
        } catch (CharacterCodingException malformed) {
            throw new EncryptionNonceAllocationFailureException(malformed);
        }
    }

    private static byte[] sha256(byte[]... components) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (byte[] component : components) {
                digest.update(component);
            }
            return digest.digest();
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }

    private record ParsedJournal(long fileSize, long highWater, byte[] lastChecksum) {
        private ParsedJournal {
            lastChecksum = lastChecksum.clone();
        }

        @Override
        public byte[] lastChecksum() {
            return lastChecksum.clone();
        }
    }
}
