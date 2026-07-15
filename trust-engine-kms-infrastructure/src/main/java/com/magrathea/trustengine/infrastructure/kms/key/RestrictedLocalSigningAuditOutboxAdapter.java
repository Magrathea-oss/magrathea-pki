package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.SigningAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.key.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.key.SigningAuditPort;
import com.magrathea.trustengine.application.kms.key.SigningFailureAuditEvent;
import com.magrathea.trustengine.application.kms.key.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.key.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.key.SigningUncertainAuditEvent;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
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
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Restricted durable local outbox using a signing-specific, non-nullable event schema.
 *
 * <p>The outbox contains reviewable signing metadata and cross-store commitments only. It stores
 * no content, digest, signature, private/provider material, credential, or transport data.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002, REQ-KMS-KEY-AUDIT-006,
 * REQ-KMS-KEY-AUDIT-014, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalSigningAuditOutboxAdapter implements SigningAuditPort {
    public static final String FILE_NAME = "signing-audit-outbox-v1.bin";
    public static final long MAX_OUTBOX_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_FRAME_BYTES = 4096;

    private static final int MAGIC = 0x4d53414f; // MSAO
    private static final short FORMAT_VERSION = 1;
    private static final short HEADER_BYTES = 8;
    private static final short FRAME_VERSION = 1;
    private static final short INTENT_FRAME = 1;
    private static final short SUCCESS_FRAME = 2;
    private static final short FAILURE_FRAME = 3;
    private static final short UNCERTAIN_FRAME = 4;
    private static final int CHECKSUM_BYTES = 32;
    private static final int FINGERPRINT_BYTES = 32;
    private static final int COMMITMENT_BYTES = 64;
    private static final int MAX_OPERATION_ID_BYTES = 64;
    private static final int MAX_CALLER_BYTES = 512;
    private static final int MAX_HANDLE_BYTES = 255;
    private static final int MAX_TOKEN_BYTES = 64;
    private static final byte[] COMMITMENT_DOMAIN =
            "MAG_SIGNING_AUDIT_FRAME_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS =
            new ConcurrentHashMap<>();

    private final Path directory;
    private final Path outbox;
    private final AuditOutboxDurability durability;
    private final ReentrantLock processLock;
    private final UserPrincipal processOwner;

    public RestrictedLocalSigningAuditOutboxAdapter(Path directory) {
        this(directory, new FileChannelAuditOutboxDurability());
    }

    /** Creates a real outbox with an observing durability boundary for acceptance validation. */
    public RestrictedLocalSigningAuditOutboxAdapter(
            Path directory,
            AuditOutboxDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory").toAbsolutePath().normalize();
        this.outbox = this.directory.resolve(FILE_NAME);
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processLock = PROCESS_LOCKS.computeIfAbsent(outbox, ignored -> new ReentrantLock());
        this.processOwner = resolveProcessOwner();
        processLock.lock();
        try {
            ensureRestrictedDirectory();
            ensureDurableOutbox();
            try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                ParsedOutbox parsed = parse(channel);
                if (parsed.committedBytes() != channel.size()) {
                    throw new IOException("Signing audit outbox ends with a torn frame");
                }
            }
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot initialize signing audit outbox", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public String recordIntentOnce(SigningIntentAuditEvent event) {
        return append(Objects.requireNonNull(event, "event"));
    }

    @Override
    public String recordSuccessOnce(SigningSuccessAuditEvent event) {
        return append(Objects.requireNonNull(event, "event"));
    }

    @Override
    public String recordFailureOnce(SigningFailureAuditEvent event) {
        return append(Objects.requireNonNull(event, "event"));
    }

    @Override
    public String recordUncertainOnce(SigningUncertainAuditEvent event) {
        return append(Objects.requireNonNull(event, "event"));
    }

    private String append(SigningAuditEvent event) {
        byte[] frame;
        try {
            frame = encodeFrame(event);
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot encode bounded signing audit event", failure);
        }
        String commitment = frameCommitment(frame);

        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            if (parsed.committedBytes() != channel.size()) {
                throw new IOException("Signing audit outbox has a torn append");
            }
            CommittedEvent existing = parsed.events().stream()
                    .filter(candidate -> candidate.event().eventId().equals(event.eventId()))
                    .findFirst()
                    .orElse(null);
            if (existing != null) {
                if (existing.event().equals(event)) {
                    return existing.frameCommitment();
                }
                throw new IOException("AUDIT_EVENT_IDENTITY_CONFLICT");
            }
            if (channel.size() + frame.length > MAX_OUTBOX_BYTES) {
                throw new IOException("Signing audit outbox capacity exceeded");
            }
            long appendPosition = channel.size();
            channel.position(appendPosition);
            writeFully(channel, ByteBuffer.wrap(frame));
            try {
                durability.forceFile(channel);
            } catch (IOException commitFailure) {
                rollbackUncommittedAppend(channel, appendPosition, commitFailure);
                throw new SigningAuditCommitFailureException();
            }
            return commitment;
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot durably append signing audit event", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public List<SigningAuditEvent> readSigningCommitted() {
        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            if (parsed.committedBytes() != channel.size()) {
                throw new IOException("Signing audit outbox ends with a torn frame");
            }
            return parsed.events().stream().map(CommittedEvent::event).toList();
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot read committed signing audit events", failure);
        } finally {
            processLock.unlock();
        }
    }

    public Path outboxPath() {
        return outbox;
    }

    /** Returns the exact domain-separated commitment of one committed signing audit frame. */
    @Override
    public String committedFrameCommitment(SigningAuditEventId eventId) {
        Objects.requireNonNull(eventId, "eventId");
        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return parse(channel).events().stream()
                    .filter(committed -> committed.event().eventId().equals(eventId))
                    .map(CommittedEvent::frameCommitment)
                    .findFirst()
                    .orElseThrow(() -> new KeyAuditOutboxFailure(
                            "Committed signing audit event does not exist", null));
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot read signing audit frame commitment", failure);
        } finally {
            processLock.unlock();
        }
    }

    private ParsedOutbox parse(FileChannel channel) throws IOException {
        verifyOutboxBoundary();
        long size = channel.size();
        if (size < HEADER_BYTES || size > MAX_OUTBOX_BYTES) {
            throw new IOException("Signing audit outbox size is outside supported bounds");
        }
        ByteBuffer stored = ByteBuffer.allocate(Math.toIntExact(size));
        channel.position(0L);
        while (stored.hasRemaining() && channel.read(stored) >= 0) {
            // Read the complete bounded file.
        }
        stored.flip();
        if (stored.getInt() != MAGIC
                || stored.getShort() != FORMAT_VERSION
                || stored.getShort() != HEADER_BYTES) {
            throw new IOException("Unsupported signing audit outbox header");
        }

        List<CommittedEvent> events = new ArrayList<>();
        Set<SigningAuditEventId> identities = new HashSet<>();
        long committedBytes = HEADER_BYTES;
        while (stored.hasRemaining()) {
            if (stored.remaining() < Integer.BYTES) {
                break;
            }
            stored.mark();
            int frameLength = stored.getInt();
            if (frameLength < CHECKSUM_BYTES + 32
                    || frameLength > MAX_FRAME_BYTES - Integer.BYTES) {
                throw new IOException("Malformed signing audit frame length");
            }
            if (stored.remaining() < frameLength) {
                break;
            }
            stored.reset();
            byte[] frame = new byte[Integer.BYTES + frameLength];
            stored.get(frame);
            SigningAuditEvent event = decodeFrame(frame);
            if (!identities.add(event.eventId())) {
                throw new IOException("Duplicate signing audit event identity");
            }
            events.add(new CommittedEvent(event, frameCommitment(frame)));
            committedBytes = stored.position();
        }
        return new ParsedOutbox(List.copyOf(events), committedBytes);
    }

    private static byte[] encodeFrame(SigningAuditEvent event) throws IOException {
        short frameType = switch (event) {
            case SigningIntentAuditEvent ignored -> INTENT_FRAME;
            case SigningSuccessAuditEvent ignored -> SUCCESS_FRAME;
            case SigningFailureAuditEvent ignored -> FAILURE_FRAME;
            case SigningUncertainAuditEvent ignored -> UNCERTAIN_FRAME;
        };
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(encoded)) {
            body.writeShort(FRAME_VERSION);
            body.writeShort(frameType);
            writeBounded(body, ascii(event.eventId().operationId().token(), MAX_OPERATION_ID_BYTES));
            writeBounded(body, ascii(event.eventId().phase().wireToken(), MAX_TOKEN_BYTES));
            writeBounded(body, utf8(event.callerIdentity(), MAX_CALLER_BYTES));
            writeBounded(body, utf8(event.keyHandle().token(), MAX_HANDLE_BYTES));
            writeBounded(body, ascii(event.operationKind().wireToken(), MAX_TOKEN_BYTES));
            writeBounded(body, ascii(event.signingScheme().wireToken(), MAX_TOKEN_BYTES));
            writeBounded(body, event.requestFingerprint().bytes());
            switch (event) {
                case SigningIntentAuditEvent intent ->
                        writeBounded(body, ascii(intent.reservationCommitment(), COMMITMENT_BYTES));
                case SigningSuccessAuditEvent success -> {
                    writeBounded(body, ascii(success.outcome().wireToken(), MAX_TOKEN_BYTES));
                    writeBounded(body, ascii(success.terminalResultCommitment(), COMMITMENT_BYTES));
                }
                case SigningFailureAuditEvent failure -> {
                    writeBounded(body, ascii(failure.outcome().wireToken(), MAX_TOKEN_BYTES));
                    writeBounded(body, ascii(failure.terminalResultCommitment(), COMMITMENT_BYTES));
                }
                case SigningUncertainAuditEvent uncertain -> {
                    writeBounded(body, ascii(uncertain.outcome().wireToken(), MAX_TOKEN_BYTES));
                    writeBounded(body, ascii(uncertain.terminalResultCommitment(), COMMITMENT_BYTES));
                }
            }
            body.writeLong(event.occurredAt().getEpochSecond());
            body.writeInt(event.occurredAt().getNano());
        }
        byte[] body = encoded.toByteArray();
        int frameLength = body.length + CHECKSUM_BYTES;
        if (Integer.BYTES + frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Signing audit frame exceeds bound");
        }
        ByteBuffer checksummed = ByteBuffer.allocate(Integer.BYTES + body.length);
        checksummed.putInt(frameLength).put(body);
        byte[] checksum = sha256(checksummed.array());
        return ByteBuffer.allocate(Integer.BYTES + frameLength)
                .put(checksummed.array())
                .put(checksum)
                .array();
    }

    private static SigningAuditEvent decodeFrame(byte[] frame) throws IOException {
        int checksumOffset = frame.length - CHECKSUM_BYTES;
        if (!MessageDigest.isEqual(
                sha256(Arrays.copyOf(frame, checksumOffset)),
                Arrays.copyOfRange(frame, checksumOffset, frame.length))) {
            throw new IOException("Signing audit frame checksum mismatch");
        }
        try (DataInputStream input = new DataInputStream(
                new ByteArrayInputStream(frame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            if (input.readShort() != FRAME_VERSION) {
                throw new IOException("Unsupported signing audit frame version");
            }
            short frameType = input.readShort();
            SigningOperationId operationId = new SigningOperationId(readAscii(
                    input, MAX_OPERATION_ID_BYTES, "operation identity"));
            SigningAuditEventPhase phase = SigningAuditEventPhase.findByWireToken(readAscii(
                            input, MAX_TOKEN_BYTES, "event phase"))
                    .orElseThrow(() -> new IOException("Unsupported signing audit phase"));
            SigningAuditEventId eventId = new SigningAuditEventId(operationId, phase);
            String caller = readUtf8(input, MAX_CALLER_BYTES, "caller identity");
            KeyHandle keyHandle = new KeyHandle(readUtf8(input, MAX_HANDLE_BYTES, "key handle"));
            SigningOperationKind operationKind = SigningOperationKind.findByWireToken(readAscii(
                            input, MAX_TOKEN_BYTES, "operation kind"))
                    .orElseThrow(() -> new IOException("Unsupported signing operation kind"));
            SigningScheme scheme = SigningScheme.findByWireToken(readAscii(
                            input, MAX_TOKEN_BYTES, "signing scheme"))
                    .orElseThrow(() -> new IOException("Unsupported signing scheme"));
            SigningRequestFingerprint fingerprint = new SigningRequestFingerprint(
                    readBounded(input, FINGERPRINT_BYTES, "request fingerprint"));
            SigningAuditEvent event;
            if (frameType == INTENT_FRAME) {
                String reservationCommitment = readAscii(
                        input, COMMITMENT_BYTES, "reservation commitment");
                event = new SigningIntentAuditEvent(
                        eventId,
                        caller,
                        keyHandle,
                        operationKind,
                        scheme,
                        fingerprint,
                        readInstant(input),
                        reservationCommitment);
            } else if (frameType == SUCCESS_FRAME
                    || frameType == FAILURE_FRAME
                    || frameType == UNCERTAIN_FRAME) {
                SigningTerminalOutcome outcome = SigningTerminalOutcome.findByWireToken(readAscii(
                                input, MAX_TOKEN_BYTES, "terminal outcome"))
                        .orElseThrow(() -> new IOException("Unsupported signing terminal outcome"));
                String resultCommitment = readAscii(
                        input, COMMITMENT_BYTES, "terminal result commitment");
                Instant occurredAt = readInstant(input);
                event = switch (frameType) {
                    case SUCCESS_FRAME -> new SigningSuccessAuditEvent(
                            eventId,
                            caller,
                            keyHandle,
                            operationKind,
                            scheme,
                            fingerprint,
                            occurredAt,
                            outcome,
                            resultCommitment);
                    case FAILURE_FRAME -> new SigningFailureAuditEvent(
                            eventId,
                            caller,
                            keyHandle,
                            operationKind,
                            scheme,
                            fingerprint,
                            occurredAt,
                            outcome,
                            resultCommitment);
                    case UNCERTAIN_FRAME -> new SigningUncertainAuditEvent(
                            eventId,
                            caller,
                            keyHandle,
                            operationKind,
                            scheme,
                            fingerprint,
                            occurredAt,
                            outcome,
                            resultCommitment);
                    default -> throw new IOException("Unsupported signing audit frame type");
                };
            } else {
                throw new IOException("Unsupported signing audit frame type");
            }
            if (input.available() != 0) {
                throw new IOException("Signing audit frame has trailing payload");
            }
            return event;
        } catch (EOFException | IllegalArgumentException failure) {
            throw new IOException("Signing audit frame contains invalid data", failure);
        }
    }

    private void ensureRestrictedDirectory() throws IOException {
        if (readAttributesIfPresent(directory) == null) {
            boolean created = false;
            try {
                Files.createDirectory(
                        directory,
                        PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
                created = true;
            } catch (FileAlreadyExistsException ignored) {
                // Validate the concurrently created directory below.
            }
            if (created && directory.getParent() != null) {
                durability.forceDirectory(directory.getParent());
            }
        }
        BasicFileAttributes attributes = readAttributes(directory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException("Signing audit outbox directory is unsafe");
        }
        Files.setPosixFilePermissions(directory, DIRECTORY_PERMISSIONS);
        var posix = Files.readAttributes(
                directory, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
            throw new IOException("Signing audit outbox directory is not owner-only");
        }
    }

    private void ensureDurableOutbox() throws IOException {
        boolean created = false;
        try {
            Files.createFile(outbox, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException ignored) {
            // Validate the existing file below.
        }
        verifyOutboxBoundary();
        if (created) {
            try (FileChannel channel = openOutbox(StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                writeFully(channel, ByteBuffer.allocate(HEADER_BYTES)
                        .putInt(MAGIC)
                        .putShort(FORMAT_VERSION)
                        .putShort(HEADER_BYTES)
                        .flip());
                durability.forceFile(channel);
            }
            durability.forceDirectory(directory);
        }
    }

    private FileChannel openOutbox(StandardOpenOption... options) throws IOException {
        BasicFileAttributes before = readAttributes(outbox);
        Set<OpenOption> noFollow = new HashSet<>(Arrays.asList(options));
        noFollow.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(outbox, noFollow);
        BasicFileAttributes after = readAttributes(outbox);
        if (before.fileKey() == null || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new IOException("Signing audit outbox identity changed");
        }
        return channel;
    }

    private void verifyOutboxBoundary() throws IOException {
        BasicFileAttributes attributes = readAttributes(outbox);
        var posix = Files.readAttributes(
                outbox, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Object linkCount = Files.getAttribute(outbox, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()
                || attributes.isSymbolicLink()
                || !posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
                || !(linkCount instanceof Number count)
                || count.longValue() != 1L) {
            throw new IOException("Signing audit outbox boundary is unsafe");
        }
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String user = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException("KMS process owner is unavailable"));
            return directory.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(user);
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot resolve signing audit outbox owner", failure);
        }
    }

    private static BasicFileAttributes readAttributes(Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    private static BasicFileAttributes readAttributesIfPresent(Path path) throws IOException {
        try {
            return readAttributes(path);
        } catch (NoSuchFileException absent) {
            return null;
        }
    }

    private static byte[] utf8(String value, int maximum) throws IOException {
        byte[] encoded = Objects.requireNonNull(value, "value").getBytes(StandardCharsets.UTF_8);
        if (encoded.length == 0 || encoded.length > maximum) {
            throw new IOException("Signing audit UTF-8 field is outside bounds");
        }
        return encoded;
    }

    private static byte[] ascii(String value, int maximum) throws IOException {
        byte[] encoded = Objects.requireNonNull(value, "value").getBytes(StandardCharsets.US_ASCII);
        if (encoded.length == 0 || encoded.length > maximum
                || !value.equals(new String(encoded, StandardCharsets.US_ASCII))) {
            throw new IOException("Signing audit ASCII field is outside bounds");
        }
        return encoded;
    }

    private static void writeBounded(DataOutputStream output, byte[] value) throws IOException {
        if (value.length > Short.MAX_VALUE) {
            throw new IOException("Signing audit field exceeds encoding bound");
        }
        output.writeShort(value.length);
        output.write(value);
    }

    private static byte[] readBounded(DataInputStream input, int maximum, String role)
            throws IOException {
        int length = input.readUnsignedShort();
        if (length == 0 || length > maximum) {
            throw new IOException("Signing audit " + role + " is outside bounds");
        }
        byte[] value = input.readNBytes(length);
        if (value.length != length) {
            throw new EOFException("Signing audit " + role + " is truncated");
        }
        return value;
    }

    private static String readAscii(DataInputStream input, int maximum, String role)
            throws IOException {
        byte[] value = readBounded(input, maximum, role);
        String decoded = new String(value, StandardCharsets.US_ASCII);
        if (!Arrays.equals(value, decoded.getBytes(StandardCharsets.US_ASCII))) {
            throw new IOException("Signing audit " + role + " is not ASCII");
        }
        return decoded;
    }

    private static String readUtf8(DataInputStream input, int maximum, String role)
            throws IOException {
        byte[] value = readBounded(input, maximum, role);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(value))
                    .toString();
        } catch (java.nio.charset.CharacterCodingException failure) {
            throw new IOException("Signing audit " + role + " is not UTF-8", failure);
        }
    }

    private static Instant readInstant(DataInputStream input) throws IOException {
        try {
            return Instant.ofEpochSecond(input.readLong(), input.readInt());
        } catch (java.time.DateTimeException failure) {
            throw new IOException("Signing audit timestamp is invalid", failure);
        }
    }

    private static byte[] sha256(byte[] value) throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IOException("SHA-256 is unavailable", impossible);
        }
    }

    private static String frameCommitment(byte[] frame) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(COMMITMENT_DOMAIN);
            digest.update(frame);
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    private void rollbackUncommittedAppend(
            FileChannel channel,
            long appendPosition,
            IOException commitFailure) {
        try {
            channel.truncate(appendPosition);
            channel.position(appendPosition);
            durability.forceFile(channel);
        } catch (IOException rollbackFailure) {
            commitFailure.addSuppressed(rollbackFailure);
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer value) throws IOException {
        while (value.hasRemaining()) {
            channel.write(value);
        }
    }

    private record CommittedEvent(SigningAuditEvent event, String frameCommitment) {
    }

    private record ParsedOutbox(List<CommittedEvent> events, long committedBytes) {
    }
}
