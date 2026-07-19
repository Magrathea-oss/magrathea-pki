package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.EncryptionTerminalAuditPort;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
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
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Owner-only restricted-local durable hand-off for terminal AES encryption-use events.
 *
 * <p>This adapter is append-only local storage. It makes no external, WORM, production-assurance,
 * regulatory, or compliance claim.</p>
 */
public final class RestrictedLocalEncryptionAuditOutboxAdapter
        implements EncryptionTerminalAuditPort {
    public static final String FILE_NAME = "aes-use-audit-outbox-v1.bin";
    private static final int MAGIC = 0x4d41454f; // MAEO
    private static final short FORMAT_VERSION = 1;
    private static final short HEADER_BYTES = 8;
    private static final short FRAME_VERSION = 1;
    private static final int CHECKSUM_BYTES = 32;
    private static final int MAX_FILE_BYTES = 16 * 1024 * 1024;
    private static final int MAX_FRAME_BYTES = 2 * 1024;
    private static final Set<java.nio.file.attribute.PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<java.nio.file.attribute.PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS =
            new ConcurrentHashMap<>();

    private final Path directory;
    private final Path outbox;
    private final Clock clock;
    private final EncryptionAuditDurability durability;
    private final ReentrantLock processLock;
    private final UserPrincipal processOwner;

    public RestrictedLocalEncryptionAuditOutboxAdapter(Path directory, Clock clock) {
        this(directory, clock, new FileChannelEncryptionAuditDurability());
    }

    public RestrictedLocalEncryptionAuditOutboxAdapter(
            Path directory, Clock clock, EncryptionAuditDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory")
                .toAbsolutePath().normalize();
        this.outbox = this.directory.resolve(FILE_NAME);
        this.clock = Objects.requireNonNull(clock, "clock");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processLock = PROCESS_LOCKS.computeIfAbsent(outbox, ignored -> new ReentrantLock());
        this.processOwner = resolveProcessOwner();
        initialize();
    }

    @Override
    public void commitSuccessfulEncrypt(
            String callerIdentity, KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        AesKeyUseAuditEvent event = new AesKeyUseAuditEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.ENCRYPT,
                encryptionScheme,
                clock.instant());
        if (event.type() != AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT) {
            throw failure(null);
        }
        byte[] frame = encode(event);
        processLock.lock();
        try (FileChannel channel = open(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            List<AesKeyUseAuditEvent> existing = parse(channel);
            long end = channel.size();
            if (end + frame.length > MAX_FILE_BYTES || existing.size() == Integer.MAX_VALUE) {
                throw new IOException("Terminal encryption audit capacity exceeded");
            }
            channel.position(end);
            writeFully(channel, ByteBuffer.wrap(frame));
            durability.forceFile(channel);
        } catch (IOException | RuntimeException appendFailure) {
            throw failure(appendFailure);
        } finally {
            processLock.unlock();
        }
    }

    public List<AesKeyUseAuditEvent> committedEvents() {
        processLock.lock();
        try (FileChannel channel = open(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return List.copyOf(parse(channel));
        } catch (IOException | RuntimeException readFailure) {
            throw failure(readFailure);
        } finally {
            processLock.unlock();
        }
    }

    public Path outboxPath() {
        return outbox;
    }

    private void initialize() {
        processLock.lock();
        try {
            boolean directoryCreated = false;
            try {
                Files.createDirectory(
                        directory,
                        PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
                directoryCreated = true;
            } catch (FileAlreadyExistsException existing) {
                // Validate the existing owner-only boundary below.
            }
            requireDirectoryBoundary();
            if (directoryCreated && directory.getParent() != null) {
                durability.forceDirectory(directory.getParent());
            }

            boolean fileCreated = false;
            try {
                Files.createFile(outbox, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
                fileCreated = true;
            } catch (FileAlreadyExistsException existing) {
                // Validate and parse the existing outbox below.
            }
            requireFileBoundary();
            try (FileChannel channel = open(StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                if (fileCreated) {
                    ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES)
                            .putInt(MAGIC)
                            .putShort(FORMAT_VERSION)
                            .putShort(HEADER_BYTES);
                    header.flip();
                    writeFully(channel, header);
                    durability.forceFile(channel);
                    durability.forceDirectory(directory);
                }
                parse(channel);
            }
        } catch (IOException | RuntimeException initializationFailure) {
            throw failure(initializationFailure);
        } finally {
            processLock.unlock();
        }
    }

    private List<AesKeyUseAuditEvent> parse(FileChannel channel) throws IOException {
        requireDirectoryBoundary();
        requireFileBoundary();
        long size = channel.size();
        if (size < HEADER_BYTES || size > MAX_FILE_BYTES) {
            throw new IOException("Terminal encryption audit size is invalid");
        }
        ByteBuffer stored = ByteBuffer.allocate(Math.toIntExact(size));
        channel.position(0L);
        while (stored.hasRemaining()) {
            int read = channel.read(stored);
            if (read < 0) {
                break;
            }
            if (read == 0) {
                throw new IOException("Terminal encryption audit read made no progress");
            }
        }
        stored.flip();
        if (stored.getInt() != MAGIC
                || stored.getShort() != FORMAT_VERSION
                || stored.getShort() != HEADER_BYTES) {
            throw new IOException("Terminal encryption audit header is invalid");
        }
        List<AesKeyUseAuditEvent> events = new ArrayList<>();
        while (stored.hasRemaining()) {
            if (stored.remaining() < Integer.BYTES) {
                throw new IOException("Terminal encryption audit frame is truncated");
            }
            int frameLength = stored.getInt();
            if (frameLength < CHECKSUM_BYTES + 24
                    || frameLength > MAX_FRAME_BYTES
                    || stored.remaining() < frameLength) {
                throw new IOException("Terminal encryption audit frame length is invalid");
            }
            byte[] frame = new byte[Integer.BYTES + frameLength];
            ByteBuffer.wrap(frame).putInt(frameLength);
            stored.get(frame, Integer.BYTES, frameLength);
            events.add(decode(frame));
        }
        return events;
    }

    private static byte[] encode(AesKeyUseAuditEvent event) {
        try {
            byte[] handle = utf8(event.keyHandle().token(), 255);
            byte[] caller = utf8(event.callerIdentity(), 512);
            ByteArrayOutputStream payloadBytes = new ByteArrayOutputStream();
            try (DataOutputStream payload = new DataOutputStream(payloadBytes)) {
                payload.writeShort(FRAME_VERSION);
                writeBytes(payload, handle);
                writeBytes(payload, caller);
                payload.writeLong(event.timestamp().getEpochSecond());
                payload.writeInt(event.timestamp().getNano());
            }
            byte[] payload = payloadBytes.toByteArray();
            int frameLength = payload.length + CHECKSUM_BYTES;
            ByteBuffer checksummed = ByteBuffer.allocate(Integer.BYTES + payload.length)
                    .putInt(frameLength)
                    .put(payload);
            byte[] checksum = sha256(checksummed.array());
            return ByteBuffer.allocate(Integer.BYTES + frameLength)
                    .put(checksummed.array())
                    .put(checksum)
                    .array();
        } catch (IOException impossible) {
            throw failure(impossible);
        }
    }

    private static AesKeyUseAuditEvent decode(byte[] frame) throws IOException {
        int checksumOffset = frame.length - CHECKSUM_BYTES;
        if (!MessageDigest.isEqual(
                sha256(Arrays.copyOf(frame, checksumOffset)),
                Arrays.copyOfRange(frame, checksumOffset, frame.length))) {
            throw new IOException("Terminal encryption audit checksum mismatch");
        }
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(
                frame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            if (input.readShort() != FRAME_VERSION) {
                throw new IOException("Terminal encryption audit frame version is unsupported");
            }
            KeyHandle handle = new KeyHandle(readUtf8(input, 255));
            String caller = readUtf8(input, 512);
            Instant timestamp = Instant.ofEpochSecond(input.readLong(), input.readInt());
            if (input.available() != 0) {
                throw new IOException("Terminal encryption audit frame has trailing data");
            }
            return new AesKeyUseAuditEvent(
                    handle,
                    caller,
                    PolicyOperation.ENCRYPT,
                    KmsEncryptionScheme.AES_256_GCM,
                    timestamp);
        } catch (EOFException | IllegalArgumentException failure) {
            throw new IOException("Terminal encryption audit frame is invalid", failure);
        }
    }

    private void requireDirectoryBoundary() throws IOException {
        var basic = Files.readAttributes(
                directory, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        var posix = Files.readAttributes(
                directory, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isDirectory()
                || basic.isSymbolicLink()
                || !posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
            throw new IOException("Terminal encryption audit directory is not owner-only");
        }
    }

    private void requireFileBoundary() throws IOException {
        var basic = Files.readAttributes(
                outbox, java.nio.file.attribute.BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        var posix = Files.readAttributes(
                outbox, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile()
                || basic.isSymbolicLink()
                || !posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
            throw new IOException("Terminal encryption audit file is not owner-only");
        }
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String userName = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException("Effective process owner is unavailable"));
            return directory.getFileSystem()
                    .getUserPrincipalLookupService()
                    .lookupPrincipalByName(userName);
        } catch (IOException failure) {
            throw failure(failure);
        }
    }

    private FileChannel open(StandardOpenOption... options) throws IOException {
        Set<OpenOption> exactOptions = new HashSet<>(Arrays.asList(options));
        exactOptions.add(LinkOption.NOFOLLOW_LINKS);
        return FileChannel.open(outbox, exactOptions);
    }

    private static byte[] utf8(String value, int maximum) throws IOException {
        byte[] bytes = Objects.requireNonNull(value, "value").getBytes(StandardCharsets.UTF_8);
        if (bytes.length == 0 || bytes.length > maximum) {
            throw new IOException("Terminal encryption audit text is outside bounds");
        }
        return bytes;
    }

    private static void writeBytes(DataOutputStream output, byte[] bytes) throws IOException {
        output.writeShort(bytes.length);
        output.write(bytes);
    }

    private static String readUtf8(DataInputStream input, int maximum) throws IOException {
        int length = input.readUnsignedShort();
        if (length < 1 || length > maximum) {
            throw new IOException("Terminal encryption audit text length is invalid");
        }
        byte[] bytes = input.readNBytes(length);
        if (bytes.length != length) {
            throw new EOFException("Terminal encryption audit text is truncated");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException failure) {
            throw new IOException("Terminal encryption audit text is invalid", failure);
        }
    }

    private static byte[] sha256(byte[] bytes) throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IOException("Terminal encryption audit checksum unavailable", impossible);
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    private static IllegalStateException failure(Throwable cause) {
        return new IllegalStateException("Restricted local terminal encryption audit failed", cause);
    }
}
