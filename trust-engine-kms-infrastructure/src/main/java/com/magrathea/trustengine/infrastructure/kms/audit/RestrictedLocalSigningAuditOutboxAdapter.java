package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.signing.SigningAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningAuditPort;
import com.magrathea.trustengine.application.kms.audit.SigningFailureAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningUncertainAuditEvent;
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
 * <p>Version 1 allocates one fixed-capacity primary/recovery slot pair per event identity. A
 * failed or torn write remains immutable evidence: recovery either re-forces the complete primary
 * or writes the pre-reserved sibling, then appends a versioned commit marker. No slot byte is
 * truncated, deleted, replaced, compacted, or rewritten.</p>
 *
 * <p>This is the first implementation of the unreleased ADR-0011 version-1 layout. There is no
 * predecessor layout to migrate: existing bytes with any other file magic or version are rejected
 * fail closed, and this adapter never silently converts, rewrites, or upgrades them.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-002, REQ-KMS-KEY-AUDIT-006,
 * REQ-KMS-KEY-AUDIT-014, REQ-KMS-KEY-AUDIT-017, ADR-0011; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalSigningAuditOutboxAdapter implements SigningAuditPort {
    public static final String FILE_NAME = "signing-audit-outbox-v1.bin";
    public static final long MAX_OUTBOX_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_FRAME_BYTES = 4096;

    // First unreleased ADR-0011 layout. Other magic/version pairs have no migration path.
    private static final int MAGIC = 0x4d534953; // MSIS: immutable signing-audit slots
    private static final int ALLOCATION_MAGIC = 0x414c4f43; // ALOC
    private static final int COMMIT_MAGIC = 0x434d4954; // CMIT
    private static final short FORMAT_VERSION = 1;
    private static final short HEADER_BYTES = 8;
    private static final short FRAME_VERSION = 2;
    private static final short ALLOCATION_VERSION = 1;
    private static final short COMMIT_VERSION = 1;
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
    private static final int ALLOCATION_BYTES = 192;
    private static final int SEGMENT_BYTES = MAX_FRAME_BYTES;
    private static final int COMMIT_MARKER_BYTES = 128;
    private static final int PRIMARY_SEGMENT_OFFSET = ALLOCATION_BYTES;
    private static final int RECOVERY_SEGMENT_OFFSET = PRIMARY_SEGMENT_OFFSET + SEGMENT_BYTES;
    private static final int PRIMARY_COMMIT_OFFSET = RECOVERY_SEGMENT_OFFSET + SEGMENT_BYTES;
    private static final int RECOVERY_COMMIT_OFFSET = PRIMARY_COMMIT_OFFSET + COMMIT_MARKER_BYTES;
    private static final int SLOT_BYTES = RECOVERY_COMMIT_OFFSET + COMMIT_MARKER_BYTES;
    private static final short PRIMARY_COPY = 1;
    private static final short RECOVERY_COPY = 2;
    private static final byte[] COMMITMENT_DOMAIN =
            "MAG_SIGNING_AUDIT_FRAME_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ALLOCATION_BINDING_DOMAIN =
            "MAG_SIGNING_AUDIT_ALLOCATION_BINDING_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FRAME_BINDING_DOMAIN =
            "MAG_SIGNING_AUDIT_SEGMENT_BINDING_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COMMIT_BINDING_DOMAIN =
            "MAG_SIGNING_AUDIT_COMMIT_BINDING_V1".getBytes(StandardCharsets.US_ASCII);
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
            frame = encodeFrame(event);
        } catch (IOException failure) {
            throw new KeyAuditOutboxFailure("Cannot encode bounded signing audit event", failure);
        }
        String commitment = frameCommitment(frame);

        processLock.lock();
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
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

            Slot slot = parsed.pendingSlot();
            if (slot == null) {
                slot = allocateSlot(channel, parsed.nextSlotOffset(), event.eventId());
            } else if (!slot.eventId().equals(event.eventId())) {
                throw new IOException("Uncommitted signing audit slot belongs to another event identity");
            }

            SegmentProbe primary = probeSegment(channel, slot.offset() + PRIMARY_SEGMENT_OFFSET);
            SegmentProbe recovery = probeSegment(channel, slot.offset() + RECOVERY_SEGMENT_OFFSET);
            requireLegalSegmentMatrix(primary, recovery);
            SegmentCopy selectedCopy;
            byte[] selectedFrame;
            if (primary.state() == SegmentState.COMPLETE) {
                requireExactEvent(primary.frame(), event);
                forceEventBytes(channel);
                selectedCopy = SegmentCopy.PRIMARY;
                selectedFrame = primary.frame();
            } else if (primary.state() == SegmentState.EMPTY) {
                writeAndForceEventBytes(
                        channel, slot.offset() + PRIMARY_SEGMENT_OFFSET, frame);
                selectedCopy = SegmentCopy.PRIMARY;
                selectedFrame = frame;
            } else if (recovery.state() == SegmentState.COMPLETE) {
                requireExactEvent(recovery.frame(), event);
                forceEventBytes(channel);
                selectedCopy = SegmentCopy.RECOVERY;
                selectedFrame = recovery.frame();
            } else {
                writeAndForceEventBytes(
                        channel, slot.offset() + RECOVERY_SEGMENT_OFFSET, frame);
                selectedCopy = SegmentCopy.RECOVERY;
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
        try (FileChannel channel = openOutbox(StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return parse(channel).events().stream().map(CommittedEvent::event).toList();
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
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
            throw new SigningAuditCommitFailureException();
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
        ByteBuffer header = readExact(channel, 0L, HEADER_BYTES);
        requireSupportedUnreleasedV1Header(header);

        List<CommittedEvent> events = new ArrayList<>();
        Set<SigningAuditEventId> identities = new HashSet<>();
        Slot pending = null;
        long slotOffset = HEADER_BYTES;
        while (size > slotOffset) {
            if (pending != null || size < slotOffset + ALLOCATION_BYTES) {
                throw new IOException("Signing audit allocation is torn or follows corruption");
            }
            byte[] allocation = readExact(channel, slotOffset, ALLOCATION_BYTES).array();
            SigningAuditEventId eventId = decodeAllocation(allocation);
            if (!identities.add(eventId)) {
                throw new IOException("Duplicate signing audit event identity");
            }
            SegmentProbe primary = probeSegment(
                    channel, slotOffset + PRIMARY_SEGMENT_OFFSET);
            SegmentProbe recovery = probeSegment(
                    channel, slotOffset + RECOVERY_SEGMENT_OFFSET);
            requireLegalSegmentMatrix(primary, recovery);
            requireSegmentIdentity(primary, eventId);
            requireSegmentIdentity(recovery, eventId);

            MarkerProbe firstMarker = probeMarker(
                    channel, slotOffset + PRIMARY_COMMIT_OFFSET, allocation);
            MarkerProbe secondMarker = probeMarker(
                    channel, slotOffset + RECOVERY_COMMIT_OFFSET, allocation);
            MarkerProbe committedMarker = selectCommittedMarker(
                    allocation,
                    primary,
                    recovery,
                    firstMarker,
                    secondMarker);
            if (committedMarker == null) {
                pending = new Slot(slotOffset, eventId, allocation, firstMarker, secondMarker);
                if (size > slotOffset + SLOT_BYTES) {
                    throw new IOException("Signing audit data exists after an uncommitted slot");
                }
                break;
            }

            SegmentProbe segment = committedMarker.copy() == PRIMARY_COPY
                    ? primary
                    : recovery;
            SigningAuditEvent event = decodeFrame(segment.frame());
            events.add(new CommittedEvent(event, frameCommitment(segment.frame())));
            slotOffset += SLOT_BYTES;
        }
        return new ParsedOutbox(List.copyOf(events), pending, slotOffset);
    }

    private static void requireSupportedUnreleasedV1Header(ByteBuffer header)
            throws IOException {
        if (header.getInt() != MAGIC
                || header.getShort() != FORMAT_VERSION
                || header.getShort() != HEADER_BYTES) {
            throw new IOException(
                    "Unsupported signing audit outbox format; unreleased v1 has no migration path");
        }
    }

    private static void requireLegalSegmentMatrix(
            SegmentProbe primary,
            SegmentProbe recovery) throws IOException {
        if ((primary.state() == SegmentState.EMPTY
                        || primary.state() == SegmentState.COMPLETE)
                && recovery.state() != SegmentState.EMPTY) {
            throw new IOException("Unexpected signing audit recovery segment bytes");
        }
        if (primary.state() == SegmentState.INVALID
                && recovery.state() == SegmentState.INVALID) {
            throw new IOException("Both immutable signing audit event segments are invalid");
        }
    }

    private static void requireSegmentIdentity(
            SegmentProbe segment,
            SigningAuditEventId allocatedIdentity) throws IOException {
        if (segment.state() == SegmentState.COMPLETE
                && !decodeFrame(segment.frame()).eventId().equals(allocatedIdentity)) {
            throw new IOException("Signing audit segment identity is mismatched");
        }
    }

    private static MarkerProbe selectCommittedMarker(
            byte[] allocation,
            SegmentProbe primary,
            SegmentProbe recovery,
            MarkerProbe firstMarker,
            MarkerProbe secondMarker) throws IOException {
        if (firstMarker.state() == MarkerState.EMPTY) {
            if (secondMarker.state() != MarkerState.EMPTY) {
                throw new IOException("Signing audit commit marker attempts are out of order");
            }
            return null;
        }
        if (firstMarker.state() == MarkerState.VALID) {
            if (secondMarker.state() != MarkerState.EMPTY) {
                throw new IOException("Signing audit commit marker has extra sibling bytes");
            }
            requireSelectedMarker(firstMarker, primary, recovery);
            return firstMarker;
        }

        SegmentCopy retryCopy = selectableCopy(primary, recovery);
        byte[] retryFrame = retryCopy == SegmentCopy.PRIMARY
                ? primary.frame()
                : recovery.frame();
        if (!isExactTornMarkerAttempt(firstMarker, allocation, retryCopy, retryFrame)) {
            throw new IOException("Signing audit first commit marker attempt is invalid");
        }
        if (secondMarker.state() == MarkerState.EMPTY) {
            return null;
        }
        if (secondMarker.state() != MarkerState.VALID) {
            throw new IOException("Signing audit second commit marker attempt is invalid");
        }
        requireSelectedMarker(secondMarker, primary, recovery);
        if (secondMarker.copy() != retryCopy.token()) {
            throw new IOException("Signing audit marker retry selected a different segment");
        }
        return secondMarker;
    }

    private static SegmentCopy selectableCopy(
            SegmentProbe primary,
            SegmentProbe recovery) throws IOException {
        if (primary.state() == SegmentState.COMPLETE
                && recovery.state() == SegmentState.EMPTY) {
            return SegmentCopy.PRIMARY;
        }
        if (primary.state() == SegmentState.INVALID
                && recovery.state() == SegmentState.COMPLETE) {
            return SegmentCopy.RECOVERY;
        }
        throw new IOException("Signing audit marker exists without a selectable segment");
    }

    private static void requireSelectedMarker(
            MarkerProbe marker,
            SegmentProbe primary,
            SegmentProbe recovery) throws IOException {
        SegmentCopy selected = selectableCopy(primary, recovery);
        SegmentProbe segment = selected == SegmentCopy.PRIMARY ? primary : recovery;
        if (marker.copy() != selected.token()
                || !MessageDigest.isEqual(
                        marker.frameBinding(),
                        boundHash(FRAME_BINDING_DOMAIN, segment.frame()))) {
            throw new IOException("Committed signing audit segment binding is invalid");
        }
    }

    private static boolean isExactTornMarkerAttempt(
            MarkerProbe marker,
            byte[] allocation,
            SegmentCopy selectedCopy,
            byte[] frame) {
        if (marker.state() != MarkerState.INVALID || marker.bytes() == null) {
            return false;
        }
        byte[] expected = encodeCommitMarker(allocation, selectedCopy.token(), frame);
        for (int prefixLength = 1; prefixLength < expected.length; prefixLength++) {
            if (Arrays.equals(
                            marker.bytes(), 0, prefixLength,
                            expected, 0, prefixLength)
                    && allZero(marker.bytes(), prefixLength, marker.bytes().length)) {
                return true;
            }
        }
        return false;
    }

    private static boolean allZero(byte[] value, int start, int end) {
        for (int index = start; index < end; index++) {
            if (value[index] != 0) {
                return false;
            }
        }
        return true;
    }

    private Slot allocateSlot(
            FileChannel channel,
            long slotOffset,
            SigningAuditEventId eventId) throws IOException {
        if (slotOffset + SLOT_BYTES > MAX_OUTBOX_BYTES) {
            throw new IOException("Signing audit outbox capacity exceeded");
        }
        byte[] allocation = encodeAllocation(eventId);
        channel.position(slotOffset);
        try {
            durability.writeSigningMetadata(channel, ByteBuffer.wrap(allocation));
            durability.forceSigningMetadata(channel);
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        }
        return new Slot(
                slotOffset,
                eventId,
                allocation,
                MarkerProbe.empty(),
                MarkerProbe.empty());
    }

    private void writeAndForceEventBytes(
            FileChannel channel,
            long segmentOffset,
            byte[] frame) {
        try {
            channel.position(segmentOffset);
            durability.writeSigningEventBytes(channel, ByteBuffer.wrap(frame));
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
            Slot slot,
            SegmentCopy selectedCopy,
            byte[] frame) {
        long markerOffset;
        if (slot.firstMarker().state() == MarkerState.EMPTY) {
            markerOffset = slot.offset() + PRIMARY_COMMIT_OFFSET;
        } else if (slot.secondMarker().state() == MarkerState.EMPTY) {
            markerOffset = slot.offset() + RECOVERY_COMMIT_OFFSET;
        } else {
            throw new KeyAuditOutboxFailure(
                    "Signing audit commit marker recovery capacity is exhausted", null);
        }
        byte[] marker = encodeCommitMarker(slot.allocation(), selectedCopy.token(), frame);
        try {
            channel.position(markerOffset);
            durability.writeSigningMetadata(channel, ByteBuffer.wrap(marker));
            durability.forceSigningMetadata(channel);
        } catch (IOException failure) {
            throw new SigningAuditCommitFailureException();
        }
    }

    private static void requireExactEvent(byte[] frame, SigningAuditEvent expected)
            throws IOException {
        SigningAuditEvent stored = decodeFrame(frame);
        boolean commonBindingMatches = stored.eventId().equals(expected.eventId())
                && stored.type().equals(expected.type())
                && stored.callerIdentity().equals(expected.callerIdentity())
                && stored.keyHandle().equals(expected.keyHandle())
                && stored.operationKind().equals(expected.operationKind())
                && stored.signingScheme().equals(expected.signingScheme())
                && stored.requestFingerprint().equals(expected.requestFingerprint())
                && stored.initialRequestTime().equals(expected.initialRequestTime())
                && stored.occurredAt().equals(expected.occurredAt());
        boolean eventBindingMatches = switch (stored) {
            case SigningIntentAuditEvent intent -> expected instanceof SigningIntentAuditEvent candidate
                    && intent.reservationCommitment().equals(candidate.reservationCommitment());
            case SigningSuccessAuditEvent success -> expected instanceof SigningSuccessAuditEvent candidate
                    && success.outcome().equals(candidate.outcome())
                    && success.terminalResultCommitment()
                            .equals(candidate.terminalResultCommitment());
            case SigningFailureAuditEvent failure -> expected instanceof SigningFailureAuditEvent candidate
                    && failure.outcome().equals(candidate.outcome())
                    && failure.terminalResultCommitment()
                            .equals(candidate.terminalResultCommitment());
            case SigningUncertainAuditEvent uncertain -> expected instanceof SigningUncertainAuditEvent candidate
                    && uncertain.outcome().equals(candidate.outcome())
                    && uncertain.terminalResultCommitment()
                            .equals(candidate.terminalResultCommitment());
        };
        if (!commonBindingMatches || !eventBindingMatches) {
            throw new IOException("AUDIT_EVENT_IDENTITY_CONFLICT");
        }
    }

    private static byte[] encodeAllocation(SigningAuditEventId eventId) throws IOException {
        byte[] operationId = ascii(eventId.operationId().token(), MAX_OPERATION_ID_BYTES);
        byte[] phase = ascii(eventId.phase().wireToken(), MAX_TOKEN_BYTES);
        ByteBuffer allocation = ByteBuffer.allocate(ALLOCATION_BYTES);
        allocation.putInt(ALLOCATION_MAGIC)
                .putShort(ALLOCATION_VERSION)
                .putShort((short) ALLOCATION_BYTES)
                .putShort((short) operationId.length)
                .put(operationId)
                .putShort((short) phase.length)
                .put(phase);
        allocation.position(ALLOCATION_BYTES - CHECKSUM_BYTES);
        allocation.put(boundHash(
                ALLOCATION_BINDING_DOMAIN,
                Arrays.copyOf(allocation.array(), ALLOCATION_BYTES - CHECKSUM_BYTES)));
        return allocation.array();
    }

    private static SigningAuditEventId decodeAllocation(byte[] allocation) throws IOException {
        if (allocation.length != ALLOCATION_BYTES
                || !MessageDigest.isEqual(
                        Arrays.copyOfRange(
                                allocation, ALLOCATION_BYTES - CHECKSUM_BYTES, ALLOCATION_BYTES),
                        boundHash(
                                ALLOCATION_BINDING_DOMAIN,
                                Arrays.copyOf(allocation, ALLOCATION_BYTES - CHECKSUM_BYTES)))) {
            throw new IOException("Signing audit allocation binding is invalid");
        }
        ByteBuffer input = ByteBuffer.wrap(allocation);
        if (input.getInt() != ALLOCATION_MAGIC
                || input.getShort() != ALLOCATION_VERSION
                || input.getShort() != ALLOCATION_BYTES) {
            throw new IOException("Unsupported signing audit allocation");
        }
        int operationLength = Short.toUnsignedInt(input.getShort());
        if (operationLength == 0 || operationLength > MAX_OPERATION_ID_BYTES) {
            throw new IOException("Signing audit allocation operation identity is outside bounds");
        }
        byte[] operation = new byte[operationLength];
        input.get(operation);
        int phaseLength = Short.toUnsignedInt(input.getShort());
        if (phaseLength == 0 || phaseLength > MAX_TOKEN_BYTES) {
            throw new IOException("Signing audit allocation phase is outside bounds");
        }
        byte[] phase = new byte[phaseLength];
        input.get(phase);
        requireZeroes(allocation, input.position(), ALLOCATION_BYTES - CHECKSUM_BYTES);
        try {
            SigningOperationId operationId = new SigningOperationId(
                    new String(operation, StandardCharsets.US_ASCII));
            SigningAuditEventPhase eventPhase = SigningAuditEventPhase.findByWireToken(
                            new String(phase, StandardCharsets.US_ASCII))
                    .orElseThrow(() -> new IOException("Unsupported signing audit allocation phase"));
            return new SigningAuditEventId(operationId, eventPhase);
        } catch (IllegalArgumentException failure) {
            throw new IOException("Signing audit allocation identity is invalid", failure);
        }
    }

    private static byte[] encodeCommitMarker(
            byte[] allocation,
            short selectedCopy,
            byte[] frame) {
        ByteBuffer marker = ByteBuffer.allocate(COMMIT_MARKER_BYTES);
        marker.putInt(COMMIT_MAGIC)
                .putShort(COMMIT_VERSION)
                .putShort((short) COMMIT_MARKER_BYTES)
                .putShort(selectedCopy)
                .putShort((short) 0)
                .put(boundHash(ALLOCATION_BINDING_DOMAIN, allocation))
                .put(boundHash(FRAME_BINDING_DOMAIN, frame));
        marker.position(COMMIT_MARKER_BYTES - CHECKSUM_BYTES);
        marker.put(boundHash(
                COMMIT_BINDING_DOMAIN,
                Arrays.copyOf(marker.array(), COMMIT_MARKER_BYTES - CHECKSUM_BYTES)));
        return marker.array();
    }

    private static MarkerProbe probeMarker(
            FileChannel channel,
            long markerOffset,
            byte[] allocation) throws IOException {
        long available = channel.size() - markerOffset;
        if (available <= 0L) {
            return MarkerProbe.empty();
        }
        int readable = (int) Math.min(available, COMMIT_MARKER_BYTES);
        byte[] readableMarker = readExact(channel, markerOffset, readable).array();
        if (allZero(readableMarker)) {
            return MarkerProbe.empty();
        }
        byte[] marker = readable == COMMIT_MARKER_BYTES
                ? readableMarker
                : Arrays.copyOf(readableMarker, COMMIT_MARKER_BYTES);
        if (readable != COMMIT_MARKER_BYTES) {
            return MarkerProbe.invalid(marker);
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(marker);
            if (input.getInt() != COMMIT_MAGIC
                    || input.getShort() != COMMIT_VERSION
                    || input.getShort() != COMMIT_MARKER_BYTES) {
                return MarkerProbe.invalid(marker);
            }
            short copy = input.getShort();
            if ((copy != PRIMARY_COPY && copy != RECOVERY_COPY) || input.getShort() != 0) {
                return MarkerProbe.invalid(marker);
            }
            byte[] allocationBinding = new byte[CHECKSUM_BYTES];
            input.get(allocationBinding);
            byte[] frameBinding = new byte[CHECKSUM_BYTES];
            input.get(frameBinding);
            requireZeroes(marker, input.position(), COMMIT_MARKER_BYTES - CHECKSUM_BYTES);
            byte[] expectedMarkerBinding = boundHash(
                    COMMIT_BINDING_DOMAIN,
                    Arrays.copyOf(marker, COMMIT_MARKER_BYTES - CHECKSUM_BYTES));
            byte[] storedMarkerBinding = Arrays.copyOfRange(
                    marker, COMMIT_MARKER_BYTES - CHECKSUM_BYTES, COMMIT_MARKER_BYTES);
            if (!MessageDigest.isEqual(
                            allocationBinding,
                            boundHash(ALLOCATION_BINDING_DOMAIN, allocation))
                    || !MessageDigest.isEqual(storedMarkerBinding, expectedMarkerBinding)) {
                return MarkerProbe.invalid(marker);
            }
            return MarkerProbe.valid(copy, frameBinding);
        } catch (IOException | RuntimeException invalid) {
            return MarkerProbe.invalid(marker);
        }
    }

    private static SegmentProbe probeSegment(FileChannel channel, long segmentOffset)
            throws IOException {
        long available = channel.size() - segmentOffset;
        if (available <= 0L) {
            return SegmentProbe.empty();
        }
        int readable = (int) Math.min(available, SEGMENT_BYTES);
        byte[] segment = readExact(channel, segmentOffset, readable).array();
        if (allZero(segment)) {
            return SegmentProbe.empty();
        }
        if (readable < Integer.BYTES) {
            return SegmentProbe.invalid();
        }
        int payloadLength = ByteBuffer.wrap(segment).getInt();
        int frameLength = Integer.BYTES + payloadLength;
        if (payloadLength < CHECKSUM_BYTES + 32
                || frameLength > MAX_FRAME_BYTES
                || readable < frameLength) {
            return SegmentProbe.invalid();
        }
        try {
            requireZeroes(segment, frameLength, readable);
            byte[] frame = Arrays.copyOf(segment, frameLength);
            decodeFrame(frame);
            return SegmentProbe.complete(frame);
        } catch (IOException | RuntimeException invalid) {
            return SegmentProbe.invalid();
        }
    }

    private static ByteBuffer readExact(FileChannel channel, long offset, int length)
            throws IOException {
        ByteBuffer target = ByteBuffer.allocate(length);
        channel.position(offset);
        while (target.hasRemaining()) {
            if (channel.read(target) < 0) {
                throw new EOFException("Signing audit storage ended unexpectedly");
            }
        }
        target.flip();
        return target;
    }

    private static void requireZeroes(byte[] value, int start, int end) throws IOException {
        for (int index = start; index < end; index++) {
            if (value[index] != 0) {
                throw new IOException("Signing audit reserved capacity contains unexpected data");
            }
        }
    }

    private static boolean allZero(byte[] value) {
        for (byte element : value) {
            if (element != 0) {
                return false;
            }
        }
        return true;
    }

    private static byte[] boundHash(byte[] domain, byte[] value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain);
            digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value.length).array());
            digest.update(value);
            return digest.digest();
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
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
            writeInstant(body, event.initialRequestTime());
            writeInstant(body, event.occurredAt());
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
                Instant initialRequestTime = readInstant(input);
                Instant occurredAt = readInstant(input);
                if (!initialRequestTime.equals(occurredAt)) {
                    throw new IOException("Signing intent time differs from its initial request time");
                }
                event = new SigningIntentAuditEvent(
                        eventId,
                        caller,
                        keyHandle,
                        operationKind,
                        scheme,
                        fingerprint,
                        initialRequestTime,
                        reservationCommitment);
            } else if (frameType == SUCCESS_FRAME
                    || frameType == FAILURE_FRAME
                    || frameType == UNCERTAIN_FRAME) {
                SigningTerminalOutcome outcome = SigningTerminalOutcome.findByWireToken(readAscii(
                                input, MAX_TOKEN_BYTES, "terminal outcome"))
                        .orElseThrow(() -> new IOException("Unsupported signing terminal outcome"));
                String resultCommitment = readAscii(
                        input, COMMITMENT_BYTES, "terminal result commitment");
                Instant initialRequestTime = readInstant(input);
                Instant occurredAt = readInstant(input);
                event = switch (frameType) {
                    case SUCCESS_FRAME -> new SigningSuccessAuditEvent(
                            eventId,
                            caller,
                            keyHandle,
                            operationKind,
                            scheme,
                            fingerprint,
                            initialRequestTime,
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
                            initialRequestTime,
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
                            initialRequestTime,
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

    private static void writeInstant(DataOutputStream output, Instant value) throws IOException {
        output.writeLong(value.getEpochSecond());
        output.writeInt(value.getNano());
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

    private static void writeFully(FileChannel channel, ByteBuffer value) throws IOException {
        while (value.hasRemaining()) {
            channel.write(value);
        }
    }

    private record CommittedEvent(SigningAuditEvent event, String frameCommitment) {
    }

    private record ParsedOutbox(
            List<CommittedEvent> events,
            Slot pendingSlot,
            long nextSlotOffset) {
    }

    private record Slot(
            long offset,
            SigningAuditEventId eventId,
            byte[] allocation,
            MarkerProbe firstMarker,
            MarkerProbe secondMarker) {
    }

    private enum SegmentState {
        EMPTY,
        COMPLETE,
        INVALID
    }

    private record SegmentProbe(SegmentState state, byte[] frame) {
        private static SegmentProbe empty() {
            return new SegmentProbe(SegmentState.EMPTY, null);
        }

        private static SegmentProbe complete(byte[] frame) {
            return new SegmentProbe(SegmentState.COMPLETE, frame);
        }

        private static SegmentProbe invalid() {
            return new SegmentProbe(SegmentState.INVALID, null);
        }
    }

    private enum MarkerState {
        EMPTY,
        VALID,
        INVALID
    }

    private record MarkerProbe(
            MarkerState state,
            short copy,
            byte[] frameBinding,
            byte[] bytes) {
        private static MarkerProbe empty() {
            return new MarkerProbe(MarkerState.EMPTY, (short) 0, null, null);
        }

        private static MarkerProbe valid(short copy, byte[] frameBinding) {
            return new MarkerProbe(MarkerState.VALID, copy, frameBinding, null);
        }

        private static MarkerProbe invalid(byte[] bytes) {
            return new MarkerProbe(MarkerState.INVALID, (short) 0, null, bytes);
        }
    }

    private enum SegmentCopy {
        PRIMARY(PRIMARY_COPY),
        RECOVERY(RECOVERY_COPY);

        private final short token;

        SegmentCopy(short token) {
            this.token = token;
        }

        private short token() {
            return token;
        }
    }
}
