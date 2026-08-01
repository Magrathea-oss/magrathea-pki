package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningAuditPort;
import com.magrathea.trustengine.application.kms.audit.SigningFailureAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningUncertainAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningAuditCommitFailureException;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.KeyAuditOutboxFailure;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Restricted durable local outbox using a signing-specific, non-nullable event schema.
 *
 * <p>Version 1 allocates one fixed-capacity primary/recovery slot pair per event identity.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002, REQ-KMS-KEY-AUDIT-006,
 * REQ-KMS-KEY-AUDIT-014, REQ-KMS-KEY-AUDIT-017, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalSigningAuditOutboxAdapter implements SigningAuditPort {
    public static final String FILE_NAME = "signing-audit-outbox-v1.bin";
    public static final long MAX_OUTBOX_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_FRAME_BYTES = SigningAuditRecordSerializer.MAX_FRAME_BYTES;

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
    private final SigningAuditRecordSerializer serializer;
    private final SigningAuditSegmentManager segmentManager;

    public RestrictedLocalSigningAuditOutboxAdapter(Path directory) {
        this(directory, new FileChannelAuditOutboxDurability());
    }

    public RestrictedLocalSigningAuditOutboxAdapter(
            Path directory,
            AuditOutboxDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory")
                .toAbsolutePath().normalize();
        this.outbox = this.directory.resolve(FILE_NAME);
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processLock = PROCESS_LOCKS.computeIfAbsent(
                outbox, ignored -> new ReentrantLock());
        this.processOwner = resolveProcessOwner();
        this.serializer = new SigningAuditRecordSerializer();
        this.segmentManager = new SigningAuditSegmentManager(this.serializer);
        processLock.lock();
        try {
            ensureRestrictedDirectory();
            ensureDurableOutbox();
            try (FileChannel channel = openOutbox(
                    StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                parse(channel);
            }
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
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
            frame = serializer.encodeFrame(event);
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot encode bounded signing audit event", failure);
        }
        String commitment = serializer.frameCommitment(frame);

        processLock.lock();
        try (FileChannel channel = openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            CommittedEvent existing = parsed.events().stream()
                    .filter(candidate -> candidate.event().eventId()
                            .equals(event.eventId()))
                    .findFirst()
                    .orElse(null);
            if (existing != null) {
                if (existing.event().equals(event)) {
                    return existing.frameCommitment();
                }
                throw new IOException("AUDIT_EVENT_IDENTITY_CONFLICT");
            }

            SigningAuditSegmentManager.Slot slot = parsed.pendingSlot();
            if (slot == null) {
                slot = allocateSlot(
                        channel, parsed.nextSlotOffset(), event.eventId());
            } else if (!slot.eventId().equals(event.eventId())) {
                throw new IOException(
                        "Uncommitted signing audit slot belongs to another event identity");
            }

            SigningAuditSegmentManager.SegmentProbe primary =
                    serializer.probeSegment(
                            channel,
                            slot.offset()
                                    + SigningAuditSegmentManager.PRIMARY_SEGMENT_OFFSET);
            SigningAuditSegmentManager.SegmentProbe recovery =
                    serializer.probeSegment(
                            channel,
                            slot.offset()
                                    + SigningAuditSegmentManager.RECOVERY_SEGMENT_OFFSET);
            segmentManager.requireLegalSegmentMatrix(primary, recovery);
            SigningAuditSegmentManager.SegmentCopy selectedCopy;
            byte[] selectedFrame;
            if (primary.state()
                    == SigningAuditSegmentManager.SegmentState.COMPLETE) {
                segmentManager.requireExactEvent(primary.frame(), event);
                forceEventBytes(channel);
                selectedCopy = SigningAuditSegmentManager.SegmentCopy.PRIMARY;
                selectedFrame = primary.frame();
            } else if (primary.state()
                    == SigningAuditSegmentManager.SegmentState.EMPTY) {
                writeAndForceEventBytes(
                        channel,
                        slot.offset()
                                + SigningAuditSegmentManager.PRIMARY_SEGMENT_OFFSET,
                        frame);
                selectedCopy = SigningAuditSegmentManager.SegmentCopy.PRIMARY;
                selectedFrame = frame;
            } else if (recovery.state()
                    == SigningAuditSegmentManager.SegmentState.COMPLETE) {
                segmentManager.requireExactEvent(recovery.frame(), event);
                forceEventBytes(channel);
                selectedCopy = SigningAuditSegmentManager.SegmentCopy.RECOVERY;
                selectedFrame = recovery.frame();
            } else {
                writeAndForceEventBytes(
                        channel,
                        slot.offset()
                                + SigningAuditSegmentManager.RECOVERY_SEGMENT_OFFSET,
                        frame);
                selectedCopy = SigningAuditSegmentManager.SegmentCopy.RECOVERY;
                selectedFrame = frame;
            }

            establishCommit(channel, slot, selectedCopy, selectedFrame);
            return commitment;
        } catch (SigningAuditCommitFailureException failure) {
            throw failure;
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public List<SigningAuditEvent> readSigningCommitted() {
        processLock.lock();
        try (FileChannel channel = openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return parse(channel).events().stream()
                    .map(CommittedEvent::event).toList();
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    public Path outboxPath() {
        return outbox;
    }

    @Override
    public String committedFrameCommitment(SigningAuditEventId eventId) {
        Objects.requireNonNull(eventId, "eventId");
        processLock.lock();
        try (FileChannel channel = openOutbox(
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return parse(channel).events().stream()
                    .filter(committed -> committed.event().eventId()
                            .equals(eventId))
                    .map(CommittedEvent::frameCommitment)
                    .findFirst()
                    .orElseThrow(() -> new KeyAuditOutboxFailure(
                            "Committed signing audit event does not exist",
                            null));
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    // --- Parsing ---

    private ParsedOutbox parse(FileChannel channel) throws IOException {
        verifyOutboxBoundary();
        long size = channel.size();
        if (size < SigningAuditRecordSerializer.HEADER_BYTES
                || size > MAX_OUTBOX_BYTES) {
            throw new IOException(
                    "Signing audit outbox size is outside supported bounds");
        }
        ByteBuffer header = SigningAuditRecordSerializer.readExact(
                channel, 0L, SigningAuditRecordSerializer.HEADER_BYTES);
        requireSupportedUnreleasedV1Header(header);

        List<CommittedEvent> events = new ArrayList<>();
        Set<SigningAuditEventId> identities = new HashSet<>();
        SigningAuditSegmentManager.Slot pending = null;
        long slotOffset = SigningAuditRecordSerializer.HEADER_BYTES;
        while (size > slotOffset) {
            if (pending != null
                    || size < slotOffset
                            + SigningAuditRecordSerializer.ALLOCATION_BYTES) {
                throw new IOException(
                        "Signing audit allocation is torn or follows corruption");
            }
            byte[] allocation = SigningAuditRecordSerializer.readExact(
                            channel, slotOffset,
                            SigningAuditRecordSerializer.ALLOCATION_BYTES)
                    .array();
            SigningAuditEventId eventId =
                    serializer.decodeAllocation(allocation);
            if (!identities.add(eventId)) {
                throw new IOException(
                        "Duplicate signing audit event identity");
            }
            SigningAuditSegmentManager.SegmentProbe primary =
                    serializer.probeSegment(
                            channel,
                            slotOffset
                                    + SigningAuditSegmentManager.PRIMARY_SEGMENT_OFFSET);
            SigningAuditSegmentManager.SegmentProbe recovery =
                    serializer.probeSegment(
                            channel,
                            slotOffset
                                    + SigningAuditSegmentManager.RECOVERY_SEGMENT_OFFSET);
            segmentManager.requireLegalSegmentMatrix(primary, recovery);
            segmentManager.requireSegmentIdentity(primary, eventId);
            segmentManager.requireSegmentIdentity(recovery, eventId);

            SigningAuditSegmentManager.MarkerProbe firstMarker =
                    serializer.probeMarker(
                            channel,
                            slotOffset
                                    + SigningAuditSegmentManager.PRIMARY_COMMIT_OFFSET,
                            allocation);
            SigningAuditSegmentManager.MarkerProbe secondMarker =
                    serializer.probeMarker(
                            channel,
                            slotOffset
                                    + SigningAuditSegmentManager.RECOVERY_COMMIT_OFFSET,
                            allocation);
            SigningAuditSegmentManager.MarkerProbe committedMarker =
                    segmentManager.selectCommittedMarker(
                            allocation, primary, recovery,
                            firstMarker, secondMarker);
            if (committedMarker == null) {
                pending = new SigningAuditSegmentManager.Slot(
                        slotOffset, eventId, allocation,
                        firstMarker, secondMarker);
                if (size > slotOffset
                        + SigningAuditSegmentManager.SLOT_BYTES) {
                    throw new IOException(
                            "Signing audit data exists after an uncommitted slot");
                }
                break;
            }

            SigningAuditSegmentManager.SegmentProbe segment =
                    committedMarker.copy()
                            == SigningAuditRecordSerializer.PRIMARY_COPY
                            ? primary : recovery;
            SigningAuditEvent event = serializer.decodeFrame(segment.frame());
            events.add(new CommittedEvent(
                    event, serializer.frameCommitment(segment.frame())));
            slotOffset += SigningAuditSegmentManager.SLOT_BYTES;
        }
        return new ParsedOutbox(
                List.copyOf(events), pending, slotOffset);
    }

    private static void requireSupportedUnreleasedV1Header(ByteBuffer header)
            throws IOException {
        if (header.getInt() != SigningAuditRecordSerializer.MAGIC
                || header.getShort()
                        != SigningAuditRecordSerializer.FORMAT_VERSION
                || header.getShort()
                        != SigningAuditRecordSerializer.HEADER_BYTES) {
            throw new IOException(
                    "Unsupported signing audit outbox format; "
                            + "unreleased v1 has no migration path");
        }
    }

    // --- Slot allocation and writes ---

    private SigningAuditSegmentManager.Slot allocateSlot(
            FileChannel channel,
            long slotOffset,
            SigningAuditEventId eventId) throws IOException {
        if (slotOffset + SigningAuditSegmentManager.SLOT_BYTES
                > MAX_OUTBOX_BYTES) {
            throw new IOException(
                    "Signing audit outbox capacity exceeded");
        }
        byte[] allocation = serializer.encodeAllocation(eventId);
        channel.position(slotOffset);
        try {
            durability.writeSigningMetadata(
                    channel, ByteBuffer.wrap(allocation));
            durability.forceSigningMetadata(channel);
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        }
        return new SigningAuditSegmentManager.Slot(
                slotOffset, eventId, allocation,
                SigningAuditSegmentManager.MarkerProbe.empty(),
                SigningAuditSegmentManager.MarkerProbe.empty());
    }

    private void writeAndForceEventBytes(
            FileChannel channel,
            long segmentOffset,
            byte[] frame) {
        try {
            channel.position(segmentOffset);
            durability.writeSigningEventBytes(
                    channel, ByteBuffer.wrap(frame));
            durability.forceFile(channel);
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        }
    }

    private void forceEventBytes(FileChannel channel) {
        try {
            durability.forceFile(channel);
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        }
    }

    private void establishCommit(
            FileChannel channel,
            SigningAuditSegmentManager.Slot slot,
            SigningAuditSegmentManager.SegmentCopy selectedCopy,
            byte[] frame) {
        long markerOffset;
        if (slot.firstMarker().state()
                == SigningAuditSegmentManager.MarkerState.EMPTY) {
            markerOffset = slot.offset()
                    + SigningAuditSegmentManager.PRIMARY_COMMIT_OFFSET;
        } else if (slot.secondMarker().state()
                == SigningAuditSegmentManager.MarkerState.EMPTY) {
            markerOffset = slot.offset()
                    + SigningAuditSegmentManager.RECOVERY_COMMIT_OFFSET;
        } else {
            throw new KeyAuditOutboxFailure(
                    "Signing audit commit marker recovery capacity is exhausted",
                    null);
        }
        byte[] marker = serializer.encodeCommitMarker(
                slot.allocation(), selectedCopy.token(), frame);
        try {
            channel.position(markerOffset);
            durability.writeSigningMetadata(
                    channel, ByteBuffer.wrap(marker));
            durability.forceSigningMetadata(channel);
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        }
    }

    // --- File and boundary management ---

    private void ensureRestrictedDirectory() throws IOException {
        if (readAttributesIfPresent(directory) == null) {
            boolean created = false;
            try {
                Files.createDirectory(
                        directory,
                        PosixFilePermissions.asFileAttribute(
                                DIRECTORY_PERMISSIONS));
                created = true;
            } catch (FileAlreadyExistsException ignored) {
            }
            if (created && directory.getParent() != null) {
                durability.forceDirectory(directory.getParent());
            }
        }
        BasicFileAttributes attributes = readAttributes(directory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException(
                    "Signing audit outbox directory is unsafe");
        }
        Files.setPosixFilePermissions(directory, DIRECTORY_PERMISSIONS);
        var posix = Files.readAttributes(
                directory,
                PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
            throw new IOException(
                    "Signing audit outbox directory is not owner-only");
        }
    }

    private void ensureDurableOutbox() throws IOException {
        boolean created = false;
        try {
            Files.createFile(
                    outbox,
                    PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException ignored) {
        }
        verifyOutboxBoundary();
        if (created) {
            try (FileChannel channel = openOutbox(StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                writeFully(channel, ByteBuffer.allocate(
                                SigningAuditRecordSerializer.HEADER_BYTES)
                        .putInt(SigningAuditRecordSerializer.MAGIC)
                        .putShort(SigningAuditRecordSerializer.FORMAT_VERSION)
                        .putShort(SigningAuditRecordSerializer.HEADER_BYTES)
                        .flip());
                durability.forceFile(channel);
            }
            durability.forceDirectory(directory);
        }
    }

    private FileChannel openOutbox(StandardOpenOption... options)
            throws IOException {
        BasicFileAttributes before = readAttributes(outbox);
        Set<OpenOption> noFollow = new HashSet<>(Arrays.asList(options));
        noFollow.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(outbox, noFollow);
        BasicFileAttributes after = readAttributes(outbox);
        if (before.fileKey() == null
                || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new IOException(
                    "Signing audit outbox identity changed");
        }
        return channel;
    }

    private void verifyOutboxBoundary() throws IOException {
        BasicFileAttributes attributes = readAttributes(outbox);
        var posix = Files.readAttributes(
                outbox,
                PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        Object linkCount = Files.getAttribute(
                outbox, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()
                || attributes.isSymbolicLink()
                || !posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
                || !(linkCount instanceof Number count)
                || count.longValue() != 1L) {
            throw new IOException(
                    "Signing audit outbox boundary is unsafe");
        }
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String user = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException(
                            "KMS process owner is unavailable"));
            return directory.getFileSystem()
                    .getUserPrincipalLookupService()
                    .lookupPrincipalByName(user);
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure(
                    "Cannot resolve signing audit outbox owner", failure);
        }
    }

    private static BasicFileAttributes readAttributes(Path path)
            throws IOException {
        return Files.readAttributes(
                path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    private static BasicFileAttributes readAttributesIfPresent(Path path)
            throws IOException {
        try {
            return readAttributes(path);
        } catch (NoSuchFileException absent) {
            return null;
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer value)
            throws IOException {
        while (value.hasRemaining()) {
            channel.write(value);
        }
    }

    // --- Internal records ---

    private record CommittedEvent(
            SigningAuditEvent event, String frameCommitment) {
    }

    private record ParsedOutbox(
            List<CommittedEvent> events,
            SigningAuditSegmentManager.Slot pendingSlot,
            long nextSlotOffset) {
    }
}
