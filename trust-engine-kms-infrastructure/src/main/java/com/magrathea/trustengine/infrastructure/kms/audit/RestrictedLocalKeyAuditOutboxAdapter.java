package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.audit.AuditEventIdentityConflictException;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.application.kms.audit.KeyAuditQueryPort;
import com.magrathea.trustengine.application.kms.audit.KeyDestructionAuditPort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
import com.magrathea.trustengine.application.kms.encryption.DecryptionTerminalAuditPort;
import com.magrathea.trustengine.application.kms.encryption.EncryptionTerminalAuditPort;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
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
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Restricted owner-only local append-only outbox for KMS audit events.
 *
 * <p>The outbox is a local durable hand-off boundary, not WORM storage, an external audit archive,
 * or compliance evidence. It never stores private-key material.</p>
 *
 * <p>Traceability: UC-AUDIT-REVIEW, REQ-KMS-KEY-AUDIT-001, REQ-KMS-KEY-AUDIT-003,
 * and REQ-KMS-KEY-AUDIT-005;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalKeyAuditOutboxAdapter
        implements KeyAuditPort, KeyAuditQueryPort, KeyDestructionAuditPort,
                EncryptionTerminalAuditPort, DecryptionTerminalAuditPort {
    public static final String FILE_NAME = "key-audit-outbox-v1.bin";
    public static final long MAX_OUTBOX_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_FRAME_BYTES = 4 * 1024;
    public static final int MAX_HANDLE_BYTES = 255;
    public static final int MAX_CALLER_IDENTITY_BYTES = 512;
    public static final int MAX_CORRELATION_IDENTITY_BYTES = 512;
    public static final int MAX_OPERATION_ID_BYTES = 255;
    public static final int MAX_ASSURANCE_SCOPE_BYTES = 1024;
    public static final int MAX_TERMINAL_OUTCOME_BYTES = 32;

    private static final int MAGIC = 0x4d4b414f; // MKAO
    private static final short FORMAT_VERSION = 1;
    private static final short HEADER_BYTES = 8;
    private static final short LEGACY_FRAME_VERSION = 1;
    private static final short DESTRUCTION_FRAME_VERSION = 2;
    private static final short FRAME_VERSION = 3;
    private static final short KEY_USE_FRAME_VERSION = 4;
    private static final int CHECKSUM_BYTES = 32;
    private static final int MAX_EVENT_TYPE_BYTES = 32;
    private static final int MAX_OPERATION_BYTES = 16;
    private static final int MAX_SCHEME_BYTES = 32;
    private static final int MAX_KEY_USE_OUTCOME_BYTES = 16;
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS = new ConcurrentHashMap<>();

    private final Path directory;
    private final Path outbox;
    private final AuditOutboxDurability durability;
    private final Clock clock;
    private final ReentrantLock processLock;
    private final UserPrincipal processOwner;
    private List<ComponentIdentity> admittedPathComponents = List.of();
    private LinuxNoFollowFileDescriptor.ObjectIdentity admittedDirectoryIdentity;
    private LinuxNoFollowFileDescriptor.ObjectIdentity admittedOutboxIdentity;

    public RestrictedLocalKeyAuditOutboxAdapter(Path directory) {
        this(directory, Clock.systemUTC(), new FileChannelAuditOutboxDurability());
    }

    /** Creates an adapter with an observing durability boundary for acceptance validation. */
    public RestrictedLocalKeyAuditOutboxAdapter(Path directory, AuditOutboxDurability durability) {
        this(directory, Clock.systemUTC(), durability);
    }

    /** Creates a canonical outbox with acceptance-controlled time and durability boundaries. */
    public RestrictedLocalKeyAuditOutboxAdapter(
            Path directory, Clock clock, AuditOutboxDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory").toAbsolutePath().normalize();
        this.outbox = this.directory.resolve(FILE_NAME);
        this.clock = Objects.requireNonNull(clock, "clock");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processLock = PROCESS_LOCKS.computeIfAbsent(outbox, ignored -> new ReentrantLock());
        this.processOwner = resolveProcessOwner();
        processLock.lock();
        try {
            ensureRestrictedDirectory();
            admittedPathComponents = capturePathComponentIdentities(directory);
            admittedDirectoryIdentity = LinuxNoFollowFileDescriptor
                    .pathnameIdentity(directory)
                    .objectIdentity();
            ensureDurableOutbox();
            admittedOutboxIdentity = LinuxNoFollowFileDescriptor
                    .pathnameIdentity(outbox)
                    .objectIdentity();
            validateExistingContent();
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot initialize restricted local key audit outbox", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void record(KeyAuditEvent event) {
        append(event, false);
    }

    @Override
    public void commitSuccessfulEncrypt(
            String callerIdentity, KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        commitKeyUse(new AesKeyUseAuditEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.ENCRYPT,
                encryptionScheme,
                clock.instant()));
    }

    @Override
    public void commitSuccessfulDecrypt(
            String callerIdentity, KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        commitKeyUse(new AesKeyUseAuditEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.DECRYPT,
                encryptionScheme,
                clock.instant()));
    }

    /** Durably appends one canonical typed AES key-use event as frame version 4. */
    public void commitKeyUse(AesKeyUseAuditEvent event) {
        byte[] frame;
        try {
            frame = encodeKeyUseFrame(Objects.requireNonNull(event, "event"));
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot encode bounded AES key-use audit event", failure);
        }
        appendEncoded(frame);
    }

    /** Returns exact typed AES key-use events recovered from complete checksum-valid v4 frames. */
    public List<AesKeyUseAuditEvent> readCommittedKeyUses() {
        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return List.copyOf(parse(channel).keyUseEvents());
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot read committed AES key-use audit events", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void recordDestructionOnce(KeyAuditEvent event) {
        if (event.type() != KeyAuditEventType.KEY_DESTROYED) {
            throw new IllegalArgumentException("Destruction outbox boundary requires KEY_DESTROYED");
        }
        append(event, true);
    }

    @Override
    public boolean containsCommittedDestruction(KeyAuditEvent event) {
        if (event.type() != KeyAuditEventType.KEY_DESTROYED) {
            throw new IllegalArgumentException("Destruction outbox boundary requires KEY_DESTROYED");
        }
        return containsCommitted(event);
    }

    private void append(KeyAuditEvent event, boolean uniqueDestructionOperation) {
        byte[] frame;
        try {
            frame = encodeFrame(Objects.requireNonNull(event, "event"));
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot encode bounded key audit event", failure);
        }

        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            long committedBytes = parsed.committedBytes();
            if (committedBytes != channel.size()) {
                throw new IOException("Audit outbox has an unrepaired trailing torn append");
            }
            if (uniqueDestructionOperation) {
                CommittedKeyAuditRecord committedIdentity = parsed.records().stream()
                        .filter(record -> event.destructionOperationId()
                                .equals(record.destructionOperationId()))
                        .findFirst()
                        .orElse(null);
                if (committedIdentity != null) {
                    if (sameContent(committedIdentity, event)) {
                        return;
                    }
                    throw new AuditEventIdentityConflictException(event.destructionOperationId());
                }
            }
            if (committedBytes + frame.length > MAX_OUTBOX_BYTES) {
                throw new IOException("Audit outbox capacity exceeded");
            }
            verifyCanonicalBoundary();
            channel.position(committedBytes);
            verifyCanonicalBoundary();
            writeFully(channel, ByteBuffer.wrap(frame));
            verifyCanonicalBoundary();
            durability.forceFile(channel);
            verifyCanonicalBoundary();
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot durably append key audit event", failure);
        } finally {
            processLock.unlock();
        }
    }

    private void appendEncoded(byte[] frame) {
        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            long committedBytes = parsed.committedBytes();
            if (committedBytes != channel.size()) {
                throw new IOException("Audit outbox has an unrepaired trailing torn append");
            }
            if (committedBytes + frame.length > MAX_OUTBOX_BYTES) {
                throw new IOException("Audit outbox capacity exceeded");
            }
            verifyCanonicalBoundary();
            channel.position(committedBytes);
            verifyCanonicalBoundary();
            writeFully(channel, ByteBuffer.wrap(frame));
            verifyCanonicalBoundary();
            durability.forceFile(channel);
            verifyCanonicalBoundary();
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot durably append AES key-use audit event", failure);
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public boolean containsCommitted(KeyAuditEvent expectedEvent) {
        Objects.requireNonNull(expectedEvent, "expectedEvent");
        return readCommitted().stream().anyMatch(record -> sameContent(record, expectedEvent));
    }

    private static boolean sameContent(CommittedKeyAuditRecord record, KeyAuditEvent event) {
        return record.type() == event.type()
                && record.keyHandle().equals(event.keyHandle())
                && record.callerIdentity().equals(event.callerIdentity())
                && record.occurredAt().equals(event.occurredAt())
                && Objects.equals(record.destructionOperationId(), event.destructionOperationId())
                && Objects.equals(record.assuranceScope(), event.assuranceScope())
                && Objects.equals(record.terminalOutcome(), event.terminalOutcome());
    }

    /** Returns only complete checksum-valid records; malformed or corrupt content is refused. */
    public List<CommittedKeyAuditRecord> readCommitted() {
        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return List.copyOf(parse(channel).records());
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot read committed key audit events", failure);
        } finally {
            processLock.unlock();
        }
    }

    public Path outboxPath() {
        return outbox;
    }

    private void ensureRestrictedDirectory() throws IOException {
        rejectSymbolicLinkComponents(directory.getParent());
        BasicFileAttributes existing = readAttributesIfPresent(directory);
        if (existing == null) {
            boolean created = false;
            try {
                Files.createDirectory(directory, PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
                created = true;
            } catch (FileAlreadyExistsException concurrentCreation) {
                // A cooperating process won exclusive creation; validate its directory below.
            }
            Path parent = directory.getParent();
            if (created && parent != null) {
                durability.forceDirectory(parent);
            }
        }
        rejectSymbolicLinkComponents(directory);
        BasicFileAttributes attributes = readAttributes(directory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException("Audit outbox directory is symbolic or non-directory");
        }
        var posixAttributes = Files.readAttributes(
                directory, java.nio.file.attribute.PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!posixAttributes.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posixAttributes.owner().equals(processOwner)) {
            throw new IOException("Audit outbox directory is not restricted to the KMS process owner");
        }
        rejectAccessGrantingAcl(directory);
    }

    private void ensureDurableOutbox() throws IOException {
        boolean created = false;
        try {
            Files.createFile(outbox, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            // Existing content is boundary-checked and parsed below.
        }
        verifyOutboxBoundary();
        if (created) {
            try (FileChannel channel = openOutbox(StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES);
                header.putInt(MAGIC).putShort(FORMAT_VERSION).putShort(HEADER_BYTES).flip();
                verifyCanonicalBoundary();
                writeFully(channel, header);
                verifyCanonicalBoundary();
                durability.forceFile(channel);
                verifyCanonicalBoundary();
                durability.forceDirectory(directory);
                verifyCanonicalBoundary();
            }
        }
    }

    private void validateExistingContent() throws IOException {
        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            validate(channel);
        } finally {
            processLock.unlock();
        }
    }

    private long validate(FileChannel channel) throws IOException {
        ParsedOutbox parsed = parse(channel);
        if (parsed.committedBytes() != channel.size()) {
            throw new IOException("Audit outbox ends with a trailing torn frame");
        }
        return parsed.committedBytes();
    }

    private ParsedOutbox parse(FileChannel channel) throws IOException {
        verifyCanonicalBoundary();
        long size = channel.size();
        if (size < HEADER_BYTES || size > MAX_OUTBOX_BYTES) {
            throw new IOException("Audit outbox size is outside supported bounds");
        }
        ByteBuffer stored = ByteBuffer.allocate(Math.toIntExact(size));
        channel.position(0L);
        while (stored.hasRemaining()) {
            verifyCanonicalBoundary();
            int read = channel.read(stored);
            if (read < 0) {
                break;
            }
        }
        verifyCanonicalBoundary();
        stored.flip();
        if (stored.getInt() != MAGIC || stored.getShort() != FORMAT_VERSION || stored.getShort() != HEADER_BYTES) {
            throw new IOException("Unsupported audit outbox header");
        }

        List<CommittedKeyAuditRecord> records = new ArrayList<>();
        List<AesKeyUseAuditEvent> keyUseEvents = new ArrayList<>();
        long committedBytes = HEADER_BYTES;
        while (stored.hasRemaining()) {
            if (stored.remaining() < Integer.BYTES) {
                break;
            }
            stored.mark();
            int frameLength = stored.getInt();
            if (frameLength < CHECKSUM_BYTES + 24 || frameLength > MAX_FRAME_BYTES - Integer.BYTES) {
                throw new IOException("Malformed or out-of-bounds audit frame length");
            }
            if (stored.remaining() < frameLength) {
                break;
            }
            stored.reset();
            byte[] frame = new byte[Integer.BYTES + frameLength];
            stored.get(frame);
            DecodedFrame decoded = decodeFrame(frame);
            if (decoded.keyAuditRecord() != null) {
                records.add(decoded.keyAuditRecord());
            } else {
                keyUseEvents.add(decoded.keyUseEvent());
            }
            committedBytes = stored.position();
        }
        return new ParsedOutbox(records, keyUseEvents, committedBytes);
    }

    private static byte[] encodeFrame(KeyAuditEvent event) throws IOException {
        byte[] eventType = utf8(event.type().name(), MAX_EVENT_TYPE_BYTES, "event type");
        byte[] handle = utf8(event.keyHandle().token(), MAX_HANDLE_BYTES, "key handle");
        byte[] caller = utf8(event.callerIdentity(), MAX_CALLER_IDENTITY_BYTES, "caller identity");
        byte[] correlation = new byte[0];
        byte[] operationId = optionalUtf8(
                event.destructionOperationId() == null ? null : event.destructionOperationId().token(),
                MAX_OPERATION_ID_BYTES,
                "destruction operation identity");
        byte[] assuranceScope = optionalUtf8(
                event.assuranceScope(), MAX_ASSURANCE_SCOPE_BYTES, "assurance scope");
        byte[] terminalOutcome = optionalUtf8(
                event.terminalOutcome() == null ? null : event.terminalOutcome().name(),
                MAX_TERMINAL_OUTCOME_BYTES,
                "terminal outcome");

        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            boolean destructionEvent = event.type() == KeyAuditEventType.KEY_DESTROYED;
            body.writeShort(destructionEvent ? FRAME_VERSION : LEGACY_FRAME_VERSION);
            writeBounded(body, eventType);
            writeBounded(body, handle);
            writeBounded(body, caller);
            writeBounded(body, correlation);
            if (destructionEvent) {
                writeBounded(body, operationId);
                writeBounded(body, assuranceScope);
                writeBounded(body, terminalOutcome);
            }
            body.writeLong(event.occurredAt().getEpochSecond());
            body.writeInt(event.occurredAt().getNano());
        }
        byte[] body = bodyBytes.toByteArray();
        int frameLength = body.length + CHECKSUM_BYTES;
        if (Integer.BYTES + frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Audit frame exceeds bound");
        }
        ByteBuffer checksummed = ByteBuffer.allocate(Integer.BYTES + body.length);
        checksummed.putInt(frameLength).put(body);
        byte[] checksum = sha256(checksummed.array());
        ByteBuffer frame = ByteBuffer.allocate(Integer.BYTES + frameLength);
        frame.put(checksummed.array()).put(checksum);
        return frame.array();
    }

    private static byte[] encodeKeyUseFrame(AesKeyUseAuditEvent event) throws IOException {
        byte[] eventType = utf8(event.type().name(), MAX_EVENT_TYPE_BYTES, "event type");
        byte[] handle = utf8(event.keyHandle().token(), MAX_HANDLE_BYTES, "key handle");
        byte[] caller = utf8(event.callerIdentity(), MAX_CALLER_IDENTITY_BYTES, "caller identity");
        byte[] operation = utf8(event.policyOperation().name(), MAX_OPERATION_BYTES, "operation");
        byte[] scheme = utf8(event.encryptionScheme().name(), MAX_SCHEME_BYTES, "scheme");
        byte[] outcome = utf8(event.outcome().name(), MAX_KEY_USE_OUTCOME_BYTES, "outcome");

        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeShort(KEY_USE_FRAME_VERSION);
            writeBounded(body, eventType);
            writeBounded(body, handle);
            writeBounded(body, caller);
            writeBounded(body, operation);
            writeBounded(body, scheme);
            writeBounded(body, outcome);
            body.writeLong(event.timestamp().getEpochSecond());
            body.writeInt(event.timestamp().getNano());
        }
        byte[] body = bodyBytes.toByteArray();
        int frameLength = body.length + CHECKSUM_BYTES;
        if (Integer.BYTES + frameLength > MAX_FRAME_BYTES) {
            throw new IOException("AES key-use audit frame exceeds bound");
        }
        ByteBuffer checksummed = ByteBuffer.allocate(Integer.BYTES + body.length);
        checksummed.putInt(frameLength).put(body);
        byte[] checksum = sha256(checksummed.array());
        return ByteBuffer.allocate(Integer.BYTES + frameLength)
                .put(checksummed.array())
                .put(checksum)
                .array();
    }

    private static DecodedFrame decodeFrame(byte[] frame) throws IOException {
        int checksumOffset = frame.length - CHECKSUM_BYTES;
        byte[] expectedChecksum = sha256(Arrays.copyOf(frame, checksumOffset));
        byte[] actualChecksum = Arrays.copyOfRange(frame, checksumOffset, frame.length);
        if (!MessageDigest.isEqual(expectedChecksum, actualChecksum)) {
            throw new IOException("Audit frame checksum mismatch");
        }
        try (DataInputStream input = new DataInputStream(
                new ByteArrayInputStream(frame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            short frameVersion = input.readShort();
            if (frameVersion == KEY_USE_FRAME_VERSION) {
                return new DecodedFrame(null, decodeKeyUsePayload(input));
            }
            if (frameVersion != LEGACY_FRAME_VERSION
                    && frameVersion != DESTRUCTION_FRAME_VERSION
                    && frameVersion != FRAME_VERSION) {
                throw new IOException("Unsupported audit frame version");
            }
            String eventType = readBounded(input, MAX_EVENT_TYPE_BYTES, "event type");
            String handle = readBounded(input, MAX_HANDLE_BYTES, "key handle");
            String caller = readBounded(input, MAX_CALLER_IDENTITY_BYTES, "caller identity");
            readBounded(input, MAX_CORRELATION_IDENTITY_BYTES, "correlation identity");
            String operationId = frameVersion >= DESTRUCTION_FRAME_VERSION
                    ? readBounded(input, MAX_OPERATION_ID_BYTES, "destruction operation identity")
                    : "";
            String assuranceScope = frameVersion >= DESTRUCTION_FRAME_VERSION
                    ? readBounded(input, MAX_ASSURANCE_SCOPE_BYTES, "assurance scope")
                    : "";
            String terminalOutcome = frameVersion == FRAME_VERSION
                    ? readBounded(input, MAX_TERMINAL_OUTCOME_BYTES, "terminal outcome")
                    : frameVersion == DESTRUCTION_FRAME_VERSION
                            ? KeyDestructionAuditOutcome.SUCCESS.name()
                            : "";
            long epochSecond = input.readLong();
            int nano = input.readInt();
            if (input.available() != 0) {
                throw new IOException("Audit frame contains unexpected trailing payload");
            }
            try {
                KeyAuditEventType type = KeyAuditEventType.valueOf(eventType);
                if (type == KeyAuditEventType.KEY_DESTROYED
                        && (operationId.isBlank()
                                || assuranceScope.isBlank()
                                || terminalOutcome.isBlank())) {
                    throw new IllegalArgumentException(
                            "KEY_DESTROYED is missing terminal identity, scope, or outcome");
                }
                if (type != KeyAuditEventType.KEY_DESTROYED
                        && (!operationId.isEmpty()
                                || !assuranceScope.isEmpty()
                                || !terminalOutcome.isEmpty())) {
                    throw new IllegalArgumentException("Non-destruction event carries destruction fields");
                }
                return new DecodedFrame(new CommittedKeyAuditRecord(
                        type,
                        new KeyHandle(handle),
                        caller,
                        Instant.ofEpochSecond(epochSecond, nano),
                        operationId.isEmpty() ? null : new DestructionOperationId(operationId),
                        assuranceScope.isEmpty() ? null : assuranceScope,
                        terminalOutcome.isEmpty()
                                ? null
                                : KeyDestructionAuditOutcome.valueOf(terminalOutcome)), null);
            } catch (IllegalArgumentException | DateTimeException failure) {
                throw new IOException("Audit frame contains unsupported event data", failure);
            }
        } catch (EOFException failure) {
            throw new IOException("Audit frame payload is truncated", failure);
        }
    }

    private static AesKeyUseAuditEvent decodeKeyUsePayload(DataInputStream input)
            throws IOException {
        String eventType = readBounded(input, MAX_EVENT_TYPE_BYTES, "event type");
        String handle = readBounded(input, MAX_HANDLE_BYTES, "key handle");
        String caller = readBounded(input, MAX_CALLER_IDENTITY_BYTES, "caller identity");
        String operation = readBounded(input, MAX_OPERATION_BYTES, "operation");
        String scheme = readBounded(input, MAX_SCHEME_BYTES, "scheme");
        String outcome = readBounded(input, MAX_KEY_USE_OUTCOME_BYTES, "outcome");
        long epochSecond = input.readLong();
        int nano = input.readInt();
        if (input.available() != 0) {
            throw new IOException("AES key-use audit frame contains unexpected trailing payload");
        }
        try {
            AesKeyUseAuditEventType type = AesKeyUseAuditEventType.valueOf(eventType);
            PolicyOperation typedOperation = PolicyOperation.valueOf(operation);
            KmsEncryptionScheme typedScheme = KmsEncryptionScheme.valueOf(scheme);
            AesKeyUseAuditOutcome typedOutcome = AesKeyUseAuditOutcome.valueOf(outcome);
            boolean consistent = typedOutcome == AesKeyUseAuditOutcome.SUCCESS
                    && typedScheme == KmsEncryptionScheme.AES_256_GCM
                    && ((type == AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT
                                    && typedOperation == PolicyOperation.ENCRYPT)
                            || (type == AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT
                                    && typedOperation == PolicyOperation.DECRYPT));
            if (!consistent) {
                throw new IllegalArgumentException("AES key-use audit fields are inconsistent");
            }
            AesKeyUseAuditEvent event = new AesKeyUseAuditEvent(
                    new KeyHandle(handle),
                    caller,
                    typedOperation,
                    typedScheme,
                    Instant.ofEpochSecond(epochSecond, nano));
            if (event.type() != type || event.outcome() != typedOutcome) {
                throw new IllegalArgumentException("AES key-use audit event is inconsistent");
            }
            return event;
        } catch (IllegalArgumentException | DateTimeException failure) {
            throw new IOException("AES key-use audit frame contains unsupported data", failure);
        }
    }

    private FileChannel openOutbox(StandardOpenOption... options) throws IOException {
        verifyCanonicalBoundary();
        FileChannel channel = LinuxNoFollowFileDescriptor.open(outbox, options);
        try {
            verifyCanonicalBoundary();
            return channel;
        } catch (IOException failure) {
            channel.close();
            throw failure;
        }
    }

    private void verifyOutboxBoundary() throws IOException {
        verifyCanonicalBoundary();
    }

    private void verifyCanonicalBoundary() throws IOException {
        rejectSymbolicLinkComponents(directory);
        if (!directory.equals(directory.toRealPath())) {
            throw new IOException("Audit outbox directory has a non-canonical alias");
        }
        for (ComponentIdentity admitted : admittedPathComponents) {
            LinuxNoFollowFileDescriptor.ObjectIdentity current = LinuxNoFollowFileDescriptor
                    .pathnameIdentity(admitted.path())
                    .objectIdentity();
            if (!admitted.identity().equals(current)) {
                throw new IOException("Audit outbox path component identity changed");
            }
        }

        LinuxNoFollowFileDescriptor.Identity directoryFacts =
                LinuxNoFollowFileDescriptor.pathnameIdentity(directory);
        if (!directoryFacts.directory()
                || !directoryFacts.permissions().equals(DIRECTORY_PERMISSIONS)
                || !directoryFacts.owner().equals(processOwner)
                || (admittedDirectoryIdentity != null
                        && !admittedDirectoryIdentity.equals(directoryFacts.objectIdentity()))) {
            throw new IOException("Audit outbox directory is not the admitted owner-only directory");
        }
        rejectAccessGrantingAcl(directory);

        LinuxNoFollowFileDescriptor.Identity outboxFacts =
                LinuxNoFollowFileDescriptor.pathnameIdentity(outbox);
        if (!outboxFacts.regularFile()
                || outboxFacts.linkCount() != 1L
                || !outboxFacts.permissions().equals(FILE_PERMISSIONS)
                || !outboxFacts.owner().equals(processOwner)
                || outboxFacts.device() != directoryFacts.device()
                || (admittedOutboxIdentity != null
                        && !admittedOutboxIdentity.equals(outboxFacts.objectIdentity()))) {
            throw new IOException("Audit outbox is not the admitted owner-only regular file");
        }
        rejectAccessGrantingAcl(outbox);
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
            if (!entry.principal().equals(processOwner)
                    && !entry.permissions().isEmpty()
                    && entry.type() == java.nio.file.attribute.AclEntryType.ALLOW) {
                throw new IOException("Audit outbox boundary has an access-granting ACL");
            }
        }
    }

    private static void rejectSymbolicLinkComponents(Path path) throws IOException {
        if (path == null) {
            return;
        }
        Path absolute = path.toAbsolutePath().normalize();
        Path current = absolute.getRoot();
        for (Path component : absolute) {
            current = current.resolve(component);
            BasicFileAttributes attributes = readAttributesIfPresent(current);
            if (attributes == null) {
                continue;
            }
            if (attributes.isSymbolicLink()) {
                throw new IOException("Audit outbox path contains a symbolic-link component");
            }
        }
    }

    private static long unixNumber(Path path, String name) throws IOException {
        Object value = Files.getAttribute(path, "unix:" + name, LinkOption.NOFOLLOW_LINKS);
        if (!(value instanceof Number number)) {
            throw new IOException("Audit outbox " + name + " identity is unavailable");
        }
        return number.longValue();
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String userName = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException("Effective KMS process owner is unavailable"));
            return directory.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(userName);
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot resolve KMS process owner for audit outbox", failure);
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

    private static byte[] utf8(String value, int maximum, String role) throws IOException {
        byte[] encoded = Objects.requireNonNull(value, role).getBytes(StandardCharsets.UTF_8);
        if (encoded.length == 0 || encoded.length > maximum) {
            throw new IOException("Audit " + role + " is outside supported bounds");
        }
        return encoded;
    }

    private static byte[] optionalUtf8(String value, int maximum, String role) throws IOException {
        if (value == null) {
            return new byte[0];
        }
        return utf8(value, maximum, role);
    }

    private static void writeBounded(DataOutputStream output, byte[] value) throws IOException {
        output.writeShort(value.length);
        output.write(value);
    }

    private static String readBounded(DataInputStream input, int maximum, String role) throws IOException {
        int length = input.readUnsignedShort();
        if (length > maximum) {
            throw new IOException("Audit " + role + " exceeds supported bound");
        }
        byte[] encoded = input.readNBytes(length);
        if (encoded.length != length) {
            throw new EOFException("Audit " + role + " is truncated");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded))
                    .toString();
        } catch (CharacterCodingException failure) {
            throw new IOException("Audit " + role + " is not valid UTF-8", failure);
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    private static byte[] sha256(byte[] value) throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IOException("SHA-256 is unavailable", impossible);
        }
    }

    private record ParsedOutbox(
            List<CommittedKeyAuditRecord> records,
            List<AesKeyUseAuditEvent> keyUseEvents,
            long committedBytes) {
    }

    private record DecodedFrame(
            CommittedKeyAuditRecord keyAuditRecord, AesKeyUseAuditEvent keyUseEvent) {
    }

    private record ComponentIdentity(
            Path path, LinuxNoFollowFileDescriptor.ObjectIdentity identity) {
    }
}
