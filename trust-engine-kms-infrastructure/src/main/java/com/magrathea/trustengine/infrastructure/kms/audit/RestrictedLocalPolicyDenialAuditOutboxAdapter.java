package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.audit.PolicyEvaluationIdConflictException;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyAuditEventType;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyDenialOutcome;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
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
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Owner-only restricted local durable outbox for canonical policy-denial events.
 *
 * <p>Format 2 gives each identity one immutable allocation and fixed primary/recovery event and
 * marker frames. Complete bytes whose force acknowledgement is unknown are re-forced unchanged;
 * physically torn primary bytes remain evidence and recovery uses only the pre-reserved sibling.
 * No allocated byte range is truncated, replaced, rewritten, or reused.</p>
 *
 * <p>This local outbox is not WORM storage, an authenticated archive, policy or administration
 * persistence, hostile-filesystem protection, or external immutable assurance.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-004, ADR-0012; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalPolicyDenialAuditOutboxAdapter
        implements PolicyDenialAuditPort {
    public static final String FILE_NAME = "policy-denial-audit-outbox-v2.bin";
    public static final long MAX_OUTBOX_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_CANONICAL_BYTES = 4000;
    public static final int EXTENT_BYTES = 8576;

    private static final int MAGIC = 0x4d504441; // MPDA
    private static final int ALLOCATION_MAGIC = 0x50414c43; // PALC
    private static final int EVENT_MAGIC = 0x50455654; // PEVT
    private static final int COMMIT_MAGIC = 0x50434d54; // PCMT
    private static final short FORMAT_VERSION = 2;
    private static final short HEADER_BYTES = 8;
    private static final short FRAME_VERSION = 2;
    private static final int CHECKSUM_BYTES = 32;
    private static final int ALLOCATION_BYTES = 128;
    private static final int EVENT_BYTES = 4096;
    private static final int COMMIT_MARKER_BYTES = 128;
    private static final int PRIMARY_EVENT_OFFSET = ALLOCATION_BYTES;
    private static final int PRIMARY_MARKER_OFFSET = PRIMARY_EVENT_OFFSET + EVENT_BYTES;
    private static final int RECOVERY_EVENT_OFFSET = PRIMARY_MARKER_OFFSET + COMMIT_MARKER_BYTES;
    private static final int RECOVERY_MARKER_OFFSET = RECOVERY_EVENT_OFFSET + EVENT_BYTES;
    private static final int PRIMARY_ORDINAL = 0;
    private static final int RECOVERY_ORDINAL = 1;
    private static final int POLICY_EVALUATION_ID_BYTES = 22;
    private static final int MAX_FIELD_NAME_BYTES = 32;
    private static final int MAX_FIELD_VALUE_BYTES = 2048;
    private static final byte[] CANONICAL_DOMAIN =
            "MAG_POLICY_DENIAL_CANONICAL_EVENT_V2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ALLOCATION_FRAME_DOMAIN =
            "MAG_POLICY_DENIAL_ALLOCATION_FRAME_V2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ALLOCATION_BINDING_DOMAIN =
            "MAG_POLICY_DENIAL_ALLOCATION_BINDING_V2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] EVENT_FRAME_DOMAIN =
            "MAG_POLICY_DENIAL_EVENT_FRAME_V2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] EVENT_FRAME_BINDING_DOMAIN =
            "MAG_POLICY_DENIAL_EVENT_FRAME_BINDING_V2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MARKER_FRAME_DOMAIN =
            "MAG_POLICY_DENIAL_MARKER_FRAME_V2".getBytes(StandardCharsets.US_ASCII);
    private static final List<String> CANONICAL_FIELD_NAMES = List.of(
            "eventType",
            "PolicyEvaluationId",
            "KeyHandle",
            "callerIdentity",
            "policyOperation",
            "PolicyId",
            "PolicyVersion",
            "denyingRuleIds",
            "originalTimestamp",
            "outcome");
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final ConcurrentHashMap<Path, ReentrantLock> PROCESS_LOCKS =
            new ConcurrentHashMap<>();

    private final Path directory;
    private final Path outbox;
    private final PolicyDenialOutboxDurability durability;
    private final ReentrantLock processLock;
    private final UserPrincipal processOwner;
    private final Set<PolicyEvaluationId> unavailableUntilReopen =
            ConcurrentHashMap.newKeySet();

    public RestrictedLocalPolicyDenialAuditOutboxAdapter(Path directory) {
        this(directory, new FileChannelPolicyDenialOutboxDurability());
    }

    /** Creates a real outbox with an explicit durability seam for acceptance instrumentation. */
    public RestrictedLocalPolicyDenialAuditOutboxAdapter(
            Path directory,
            PolicyDenialOutboxDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory")
                .toAbsolutePath()
                .normalize();
        this.outbox = this.directory.resolve(FILE_NAME);
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processLock = PROCESS_LOCKS.computeIfAbsent(outbox, ignored -> new ReentrantLock());
        this.processOwner = resolveProcessOwner();
        processLock.lock();
        try {
            ensureRestrictedDirectory();
            ensureDurableOutbox();
            try (FileChannel channel = openOutbox(
                            StandardOpenOption.READ, StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                ParsedOutbox parsed = parse(channel);
                recoverOnReopen(channel, parsed);
                parse(channel);
            }
        } catch (PolicyDenialAuditCommitFailureException failure) {
            throw failure;
        } catch (IOException | OverlappingFileLockException | SecurityException
                | UnsupportedOperationException failure) {
            throw new PolicyDenialAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void commitOnce(PolicyDenialEvent event) {
        PolicyDenialEvent exactEvent = Objects.requireNonNull(event, "event");
        byte[] canonical = canonicalOrFail(exactEvent);
        byte[] canonicalHash = boundHash(CANONICAL_DOMAIN, canonical);

        processLock.lock();
        try (FileChannel channel = openOutbox(
                        StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            Allocation existing = parsed.allocations().stream()
                    .filter(candidate -> candidate.policyEvaluationId()
                            .equals(exactEvent.policyEvaluationId()))
                    .findFirst()
                    .orElse(null);
            if (existing != null && !MessageDigest.isEqual(
                    existing.canonicalHash(), canonicalHash)) {
                throw new PolicyEvaluationIdConflictException();
            }
            CommittedEvent committed = parsed.events().stream()
                    .filter(candidate -> candidate.event().policyEvaluationId()
                            .equals(exactEvent.policyEvaluationId()))
                    .findFirst()
                    .orElse(null);
            if (committed != null) {
                if (unavailableUntilReopen.contains(exactEvent.policyEvaluationId())) {
                    throw new PolicyDenialAuditCommitFailureException();
                }
                return;
            }
            if (unavailableUntilReopen.contains(exactEvent.policyEvaluationId())) {
                throw new PolicyDenialAuditCommitFailureException();
            }

            Extent pending = parsed.pendingExtent();
            if (pending != null && !pending.allocation().policyEvaluationId()
                    .equals(exactEvent.policyEvaluationId())) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            Allocation allocation = pending == null
                    ? allocateExtent(
                            channel,
                            parsed.nextExtentOffset(),
                            parsed.allocations().size(),
                            exactEvent.policyEvaluationId(),
                            canonicalHash)
                    : pending.allocation();
            if (pending == null || pending.primaryEvent().state() == FrameState.EMPTY) {
                byte[] primary = encodeEventFrame(
                        PRIMARY_ORDINAL, canonical, canonicalHash);
                writeAndForceEvent(
                        channel,
                        allocation.offset() + PRIMARY_EVENT_OFFSET,
                        primary,
                        exactEvent.policyEvaluationId());
                writeAndForceMarker(
                        channel,
                        allocation,
                        PRIMARY_ORDINAL,
                        PRIMARY_ORDINAL,
                        primary,
                        exactEvent.policyEvaluationId());
            } else if (pending.primaryEvent().state() == FrameState.COMPLETE
                    && pending.primaryMarker().state() == FrameState.EMPTY) {
                writeAndForceMarker(
                        channel,
                        allocation,
                        PRIMARY_ORDINAL,
                        PRIMARY_ORDINAL,
                        pending.primaryEvent().bytes(),
                        exactEvent.policyEvaluationId());
            } else if (pending.primaryEvent().state() == FrameState.TORN
                    && pending.primaryMarker().state() == FrameState.EMPTY
                    && pending.recoveryEvent().state() == FrameState.EMPTY) {
                byte[] recovery = encodeEventFrame(
                        RECOVERY_ORDINAL, canonical, canonicalHash);
                writeAndForceEvent(
                        channel,
                        allocation.offset() + RECOVERY_EVENT_OFFSET,
                        recovery,
                        exactEvent.policyEvaluationId());
                writeAndForceMarker(
                        channel,
                        allocation,
                        RECOVERY_ORDINAL,
                        RECOVERY_ORDINAL,
                        recovery,
                        exactEvent.policyEvaluationId());
            } else if (pending.primaryEvent().state() == FrameState.COMPLETE
                    && pending.primaryMarker().state() == FrameState.TORN
                    && pending.recoveryMarker().state() == FrameState.EMPTY) {
                writeAndForceMarker(
                        channel,
                        allocation,
                        RECOVERY_ORDINAL,
                        PRIMARY_ORDINAL,
                        pending.primaryEvent().bytes(),
                        exactEvent.policyEvaluationId());
            } else {
                throw new PolicyDenialAuditCommitFailureException();
            }
        } catch (PolicyEvaluationIdConflictException
                | PolicyDenialAuditCommitFailureException failure) {
            throw failure;
        } catch (IOException | OverlappingFileLockException | SecurityException
                | UnsupportedOperationException failure) {
            unavailableUntilReopen.add(exactEvent.policyEvaluationId());
            throw new PolicyDenialAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    /**
     * Completes the bounded recovery copy from the exact upstream canonical event without returning
     * the audit-port acknowledgement that releases an application denial.
     */
    public void recoverPending(PolicyDenialEvent event) {
        PolicyDenialEvent exactEvent = Objects.requireNonNull(event, "event");
        byte[] canonical = canonicalOrFail(exactEvent);
        byte[] canonicalHash = boundHash(CANONICAL_DOMAIN, canonical);
        processLock.lock();
        try (FileChannel channel = openOutbox(
                        StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            Extent pending = parsed.pendingExtent();
            if (pending == null || !pending.allocation().policyEvaluationId()
                    .equals(exactEvent.policyEvaluationId())) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            if (!MessageDigest.isEqual(pending.allocation().canonicalHash(), canonicalHash)) {
                throw new PolicyEvaluationIdConflictException();
            }
            if (pending.primaryEvent().state() != FrameState.TORN
                    || pending.primaryMarker().state() != FrameState.EMPTY
                    || pending.recoveryEvent().state() != FrameState.EMPTY
                    || pending.recoveryMarker().state() != FrameState.EMPTY) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            byte[] recovery = encodeEventFrame(RECOVERY_ORDINAL, canonical, canonicalHash);
            writeAndForceEvent(
                    channel,
                    pending.allocation().offset() + RECOVERY_EVENT_OFFSET,
                    recovery,
                    exactEvent.policyEvaluationId());
            writeAndForceMarker(
                    channel,
                    pending.allocation(),
                    RECOVERY_ORDINAL,
                    RECOVERY_ORDINAL,
                    recovery,
                    exactEvent.policyEvaluationId());
            parse(channel);
        } catch (PolicyEvaluationIdConflictException
                | PolicyDenialAuditCommitFailureException failure) {
            throw failure;
        } catch (IOException | OverlappingFileLockException | SecurityException
                | UnsupportedOperationException failure) {
            unavailableUntilReopen.add(exactEvent.policyEvaluationId());
            throw new PolicyDenialAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    private static byte[] canonicalOrFail(PolicyDenialEvent event) {
        try {
            return encodeCanonical(event);
        } catch (IOException failure) {
            throw new PolicyDenialAuditCommitFailureException();
        }
    }

    @Override
    public Optional<PolicyDenialEvent> findCommitted(PolicyEvaluationId policyEvaluationId) {
        Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        return readCommittedRecords().stream()
                .map(CommittedEvent::event)
                .filter(event -> event.policyEvaluationId().equals(policyEvaluationId))
                .findFirst();
    }

    /** Returns only marker-committed, canonical events in durable order. */
    public List<PolicyDenialEvent> readCommitted() {
        return readCommittedRecords().stream().map(CommittedEvent::event).toList();
    }

    /** Returns a defensive copy of the exact canonical serialization committed for the identity. */
    public byte[] canonicalSerialization(PolicyEvaluationId policyEvaluationId) {
        Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        return readCommittedRecords().stream()
                .filter(committed -> committed.event().policyEvaluationId()
                        .equals(policyEvaluationId))
                .map(committed -> committed.canonical().clone())
                .findFirst()
                .orElseThrow(PolicyDenialAuditCommitFailureException::new);
    }

    public Path outboxPath() {
        return outbox;
    }

    private List<CommittedEvent> readCommittedRecords() {
        processLock.lock();
        try (FileChannel channel = openOutbox(
                        StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            return parse(channel).events().stream()
                    .filter(committed -> !unavailableUntilReopen.contains(
                            committed.event().policyEvaluationId()))
                    .toList();
        } catch (IOException | OverlappingFileLockException | SecurityException
                | UnsupportedOperationException failure) {
            throw new PolicyDenialAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    private ParsedOutbox parse(FileChannel channel) throws IOException {
        verifyOutboxBoundary();
        long size = channel.size();
        if (size < HEADER_BYTES || size > MAX_OUTBOX_BYTES) {
            throw new IOException("Policy-denial outbox size is outside bounds");
        }
        ByteBuffer header = readExact(channel, 0L, HEADER_BYTES);
        if (header.getInt() != MAGIC
                || header.getShort() != FORMAT_VERSION
                || header.getShort() != HEADER_BYTES) {
            throw new IOException("Unsupported policy-denial outbox header");
        }

        List<CommittedEvent> committed = new ArrayList<>();
        List<Allocation> allocations = new ArrayList<>();
        Set<PolicyEvaluationId> identities = new HashSet<>();
        Extent pending = null;
        long extentOffset = HEADER_BYTES;
        int extentOrdinal = 0;
        while (size > extentOffset) {
            if (size < extentOffset + ALLOCATION_BYTES) {
                throw new IOException("Policy-denial allocation is torn");
            }
            byte[] allocationBytes = readExact(channel, extentOffset, ALLOCATION_BYTES).array();
            Allocation allocation = decodeAllocation(
                    extentOffset, extentOrdinal, allocationBytes);
            if (!identities.add(allocation.policyEvaluationId())) {
                throw new IOException("Duplicate PolicyEvaluationId allocation");
            }
            allocations.add(allocation);

            EventFrame primaryEvent = probeEventFrame(
                    channel, extentOffset + PRIMARY_EVENT_OFFSET, PRIMARY_ORDINAL);
            MarkerFrame primaryMarker = probeMarkerFrame(
                    channel, extentOffset + PRIMARY_MARKER_OFFSET, PRIMARY_ORDINAL);
            EventFrame recoveryEvent = probeEventFrame(
                    channel, extentOffset + RECOVERY_EVENT_OFFSET, RECOVERY_ORDINAL);
            MarkerFrame recoveryMarker = probeMarkerFrame(
                    channel, extentOffset + RECOVERY_MARKER_OFFSET, RECOVERY_ORDINAL);
            Extent extent = new Extent(
                    allocation,
                    primaryEvent,
                    primaryMarker,
                    recoveryEvent,
                    recoveryMarker);
            rejectCorruptFrames(extent);
            validateCompleteEvent(allocation, primaryEvent);
            validateCompleteEvent(allocation, recoveryEvent);
            validateCompleteMarker(allocation, primaryMarker, primaryEvent, recoveryEvent);
            validateCompleteMarker(allocation, recoveryMarker, primaryEvent, recoveryEvent);

            if (primaryMarker.state() == FrameState.COMPLETE) {
                if (recoveryEvent.state() != FrameState.EMPTY
                        || recoveryMarker.state() != FrameState.EMPTY
                        || primaryMarker.selectedOrdinal() != PRIMARY_ORDINAL) {
                    throw new IOException("Recovery data follows a committed primary path");
                }
                committed.add(committedEvent(extent, primaryMarker));
            } else if (recoveryMarker.state() == FrameState.COMPLETE) {
                validateRecoveryPath(extent);
                committed.add(committedEvent(extent, recoveryMarker));
            } else {
                validatePendingPath(extent);
                if (pending != null || size > extentOffset + EXTENT_BYTES) {
                    throw new IOException("Data follows an unfinished policy-denial extent");
                }
                pending = extent;
                break;
            }
            extentOffset += EXTENT_BYTES;
            extentOrdinal++;
        }
        long nextOffset = pending == null
                ? HEADER_BYTES + (long) allocations.size() * EXTENT_BYTES
                : pending.allocation().offset() + EXTENT_BYTES;
        return new ParsedOutbox(
                List.copyOf(committed),
                List.copyOf(allocations),
                pending,
                nextOffset);
    }

    private void recoverOnReopen(FileChannel channel, ParsedOutbox parsed) throws IOException {
        for (CommittedEvent committed : parsed.events()) {
            long markerOffset = committed.allocation().offset()
                    + (committed.markerOrdinal() == PRIMARY_ORDINAL
                            ? PRIMARY_MARKER_OFFSET
                            : RECOVERY_MARKER_OFFSET);
            durability.forceCommitMarker(channel, markerOffset);
        }
        Extent pending = parsed.pendingExtent();
        if (pending == null) {
            return;
        }
        Allocation allocation = pending.allocation();
        durability.forceAllocation(channel, allocation.offset());
        if (pending.primaryEvent().state() == FrameState.COMPLETE
                && pending.primaryMarker().state() == FrameState.EMPTY) {
            long eventOffset = allocation.offset() + PRIMARY_EVENT_OFFSET;
            durability.forceEvent(channel, eventOffset);
            writeAndForceMarker(
                    channel,
                    allocation,
                    PRIMARY_ORDINAL,
                    PRIMARY_ORDINAL,
                    pending.primaryEvent().bytes(),
                    allocation.policyEvaluationId());
        } else if (pending.primaryEvent().state() == FrameState.TORN
                && pending.recoveryEvent().state() == FrameState.COMPLETE) {
            long eventOffset = allocation.offset() + RECOVERY_EVENT_OFFSET;
            durability.forceEvent(channel, eventOffset);
            writeAndForceMarker(
                    channel,
                    allocation,
                    RECOVERY_ORDINAL,
                    RECOVERY_ORDINAL,
                    pending.recoveryEvent().bytes(),
                    allocation.policyEvaluationId());
        } else if (pending.primaryEvent().state() == FrameState.COMPLETE
                && pending.primaryMarker().state() == FrameState.TORN) {
            writeAndForceMarker(
                    channel,
                    allocation,
                    RECOVERY_ORDINAL,
                    PRIMARY_ORDINAL,
                    pending.primaryEvent().bytes(),
                    allocation.policyEvaluationId());
        }
    }

    private Allocation allocateExtent(
            FileChannel channel,
            long offset,
            int ordinal,
            PolicyEvaluationId policyEvaluationId,
            byte[] canonicalHash) throws IOException {
        if (offset > MAX_OUTBOX_BYTES - EXTENT_BYTES) {
            throw new PolicyDenialAuditCommitFailureException();
        }
        byte[] bytes = encodeAllocation(ordinal, policyEvaluationId, canonicalHash);
        durability.writeAllocation(channel, offset, ByteBuffer.wrap(bytes));
        durability.forceAllocation(channel, offset);
        return new Allocation(offset, ordinal, policyEvaluationId, canonicalHash, bytes);
    }

    private void writeAndForceEvent(
            FileChannel channel,
            long offset,
            byte[] frame,
            PolicyEvaluationId identity) throws IOException {
        try {
            durability.writeEvent(channel, offset, ByteBuffer.wrap(frame));
            durability.forceEvent(channel, offset);
        } catch (IOException failure) {
            unavailableUntilReopen.add(identity);
            throw failure;
        }
    }

    private void writeAndForceMarker(
            FileChannel channel,
            Allocation allocation,
            int markerOrdinal,
            int selectedOrdinal,
            byte[] eventFrame,
            PolicyEvaluationId identity) throws IOException {
        long offset = allocation.offset()
                + (markerOrdinal == PRIMARY_ORDINAL
                        ? PRIMARY_MARKER_OFFSET
                        : RECOVERY_MARKER_OFFSET);
        byte[] marker = encodeCommitMarker(
                markerOrdinal, selectedOrdinal, allocation.bytes(), eventFrame);
        try {
            durability.writeCommitMarker(channel, offset, ByteBuffer.wrap(marker));
            durability.forceCommitMarker(channel, offset);
        } catch (IOException failure) {
            unavailableUntilReopen.add(identity);
            throw failure;
        }
    }

    private static byte[] encodeAllocation(
            int ordinal,
            PolicyEvaluationId identity,
            byte[] canonicalHash) {
        byte[] token = identity.token().getBytes(StandardCharsets.US_ASCII);
        ByteBuffer allocation = ByteBuffer.allocate(ALLOCATION_BYTES);
        allocation.putInt(ALLOCATION_MAGIC)
                .putShort(FRAME_VERSION)
                .putShort((short) ALLOCATION_BYTES)
                .putInt(ordinal)
                .putShort((short) token.length)
                .putShort((short) 0)
                .put(token)
                .put(canonicalHash);
        allocation.position(ALLOCATION_BYTES - CHECKSUM_BYTES);
        allocation.put(boundHash(
                ALLOCATION_FRAME_DOMAIN,
                Arrays.copyOf(allocation.array(), ALLOCATION_BYTES - CHECKSUM_BYTES)));
        return allocation.array();
    }

    private static Allocation decodeAllocation(
            long offset,
            int expectedOrdinal,
            byte[] allocation) throws IOException {
        if (allocation.length != ALLOCATION_BYTES
                || !MessageDigest.isEqual(
                        Arrays.copyOfRange(
                                allocation, ALLOCATION_BYTES - CHECKSUM_BYTES, ALLOCATION_BYTES),
                        boundHash(
                                ALLOCATION_FRAME_DOMAIN,
                                Arrays.copyOf(allocation, ALLOCATION_BYTES - CHECKSUM_BYTES)))) {
            throw new IOException("Policy-denial allocation checksum is invalid");
        }
        ByteBuffer input = ByteBuffer.wrap(allocation);
        if (input.getInt() != ALLOCATION_MAGIC
                || input.getShort() != FRAME_VERSION
                || input.getShort() != ALLOCATION_BYTES
                || input.getInt() != expectedOrdinal
                || input.getShort() != POLICY_EVALUATION_ID_BYTES
                || input.getShort() != 0) {
            throw new IOException("Unsupported policy-denial allocation");
        }
        byte[] token = new byte[POLICY_EVALUATION_ID_BYTES];
        input.get(token);
        byte[] canonicalHash = new byte[CHECKSUM_BYTES];
        input.get(canonicalHash);
        requireZeroes(allocation, input.position(), ALLOCATION_BYTES - CHECKSUM_BYTES);
        try {
            PolicyEvaluationId identity = new PolicyEvaluationId(
                    new String(token, StandardCharsets.US_ASCII));
            return new Allocation(
                    offset, expectedOrdinal, identity, canonicalHash, allocation);
        } catch (IllegalArgumentException failure) {
            throw new IOException("Policy-denial allocation identity is invalid", failure);
        }
    }

    private static byte[] encodeEventFrame(
            int ordinal,
            byte[] canonical,
            byte[] canonicalHash) throws IOException {
        if (canonical.length == 0 || canonical.length > MAX_CANONICAL_BYTES) {
            throw new IOException("Canonical policy-denial event is outside bounds");
        }
        ByteBuffer frame = ByteBuffer.allocate(EVENT_BYTES);
        frame.putInt(EVENT_MAGIC)
                .putShort(FRAME_VERSION)
                .putShort((short) EVENT_BYTES)
                .putInt(ordinal)
                .putInt(canonical.length)
                .put(canonicalHash)
                .put(canonical);
        int checksumOffset = frame.position();
        frame.put(boundHash(
                EVENT_FRAME_DOMAIN,
                Arrays.copyOf(frame.array(), checksumOffset)));
        return frame.array();
    }

    private static EventFrame probeEventFrame(
            FileChannel channel,
            long offset,
            int expectedOrdinal) throws IOException {
        byte[] bytes = readAvailable(channel, offset, EVENT_BYTES);
        if (bytes.length == 0 || allZero(bytes)) {
            return EventFrame.empty();
        }
        if (bytes.length < 16) {
            return EventFrame.torn(bytes);
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(bytes);
            if (input.getInt() != EVENT_MAGIC
                    || input.getShort() != FRAME_VERSION
                    || input.getShort() != EVENT_BYTES
                    || input.getInt() != expectedOrdinal) {
                return EventFrame.corrupt(bytes);
            }
            int canonicalLength = input.getInt();
            if (canonicalLength <= 0 || canonicalLength > MAX_CANONICAL_BYTES) {
                return EventFrame.corrupt(bytes);
            }
            long checksumOffsetCandidate = 16L + CHECKSUM_BYTES + canonicalLength;
            long encodedLengthCandidate = checksumOffsetCandidate + CHECKSUM_BYTES;
            if (encodedLengthCandidate > EVENT_BYTES) {
                return EventFrame.corrupt(bytes);
            }
            int checksumOffset = Math.toIntExact(checksumOffsetCandidate);
            int encodedLength = Math.toIntExact(encodedLengthCandidate);
            if (bytes.length < encodedLength) {
                return EventFrame.torn(bytes);
            }
            byte[] canonicalHash = new byte[CHECKSUM_BYTES];
            input.get(canonicalHash);
            byte[] canonical = new byte[canonicalLength];
            input.get(canonical);
            byte[] storedChecksum = Arrays.copyOfRange(
                    bytes, checksumOffset, encodedLength);
            if (!allZero(bytes, encodedLength, bytes.length)) {
                return EventFrame.corrupt(bytes);
            }
            byte[] expectedChecksum = boundHash(
                    EVENT_FRAME_DOMAIN,
                    Arrays.copyOf(bytes, checksumOffset));
            if (!MessageDigest.isEqual(storedChecksum, expectedChecksum)) {
                return allZero(storedChecksum)
                        ? EventFrame.torn(bytes)
                        : EventFrame.corrupt(bytes);
            }
            if (bytes.length != EVENT_BYTES) {
                return EventFrame.torn(bytes);
            }
            return EventFrame.complete(
                    expectedOrdinal, canonicalHash, canonical, bytes);
        } catch (RuntimeException failure) {
            return EventFrame.corrupt(bytes);
        }
    }

    private static byte[] encodeCommitMarker(
            int markerOrdinal,
            int selectedOrdinal,
            byte[] allocation,
            byte[] eventFrame) {
        ByteBuffer marker = ByteBuffer.allocate(COMMIT_MARKER_BYTES);
        marker.putInt(COMMIT_MAGIC)
                .putShort(FRAME_VERSION)
                .putShort((short) COMMIT_MARKER_BYTES)
                .putInt(markerOrdinal)
                .putInt(selectedOrdinal)
                .put(boundHash(ALLOCATION_BINDING_DOMAIN, allocation))
                .put(boundHash(EVENT_FRAME_BINDING_DOMAIN, eventFrame));
        marker.position(COMMIT_MARKER_BYTES - CHECKSUM_BYTES);
        marker.put(boundHash(
                MARKER_FRAME_DOMAIN,
                Arrays.copyOf(marker.array(), COMMIT_MARKER_BYTES - CHECKSUM_BYTES)));
        return marker.array();
    }

    private static MarkerFrame probeMarkerFrame(
            FileChannel channel,
            long offset,
            int expectedOrdinal) throws IOException {
        byte[] bytes = readAvailable(channel, offset, COMMIT_MARKER_BYTES);
        if (bytes.length == 0 || allZero(bytes)) {
            return MarkerFrame.empty();
        }
        if (bytes.length < 16) {
            return MarkerFrame.torn(bytes);
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(bytes);
            if (input.getInt() != COMMIT_MAGIC
                    || input.getShort() != FRAME_VERSION
                    || input.getShort() != COMMIT_MARKER_BYTES
                    || input.getInt() != expectedOrdinal) {
                return MarkerFrame.corrupt(bytes);
            }
            int selectedOrdinal = input.getInt();
            if (bytes.length < COMMIT_MARKER_BYTES) {
                return MarkerFrame.torn(bytes);
            }
            byte[] allocationBinding = new byte[CHECKSUM_BYTES];
            input.get(allocationBinding);
            byte[] eventFrameBinding = new byte[CHECKSUM_BYTES];
            input.get(eventFrameBinding);
            if (bytes.length != COMMIT_MARKER_BYTES
                    || !allZero(bytes, input.position(), COMMIT_MARKER_BYTES - CHECKSUM_BYTES)) {
                return MarkerFrame.corrupt(bytes);
            }
            byte[] storedChecksum = Arrays.copyOfRange(
                    bytes, COMMIT_MARKER_BYTES - CHECKSUM_BYTES, COMMIT_MARKER_BYTES);
            byte[] expectedChecksum = boundHash(
                    MARKER_FRAME_DOMAIN,
                    Arrays.copyOf(bytes, COMMIT_MARKER_BYTES - CHECKSUM_BYTES));
            if (!MessageDigest.isEqual(storedChecksum, expectedChecksum)) {
                return allZero(storedChecksum)
                        ? MarkerFrame.torn(bytes)
                        : MarkerFrame.corrupt(bytes);
            }
            return MarkerFrame.complete(
                    expectedOrdinal,
                    selectedOrdinal,
                    allocationBinding,
                    eventFrameBinding,
                    bytes);
        } catch (RuntimeException failure) {
            return MarkerFrame.corrupt(bytes);
        }
    }

    private static void rejectCorruptFrames(Extent extent) throws IOException {
        if (extent.primaryEvent().state() == FrameState.CORRUPT
                || extent.primaryMarker().state() == FrameState.CORRUPT
                || extent.recoveryEvent().state() == FrameState.CORRUPT
                || extent.recoveryMarker().state() == FrameState.CORRUPT) {
            throw new IOException("Policy-denial extent contains non-prefix corruption: "
                    + extent.primaryEvent().state() + "/"
                    + extent.primaryMarker().state() + "/"
                    + extent.recoveryEvent().state() + "/"
                    + extent.recoveryMarker().state());
        }
    }

    private static void validateCompleteEvent(
            Allocation allocation,
            EventFrame frame) throws IOException {
        if (frame.state() != FrameState.COMPLETE) {
            return;
        }
        if (!MessageDigest.isEqual(frame.canonicalHash(), allocation.canonicalHash())
                || !MessageDigest.isEqual(
                        frame.canonicalHash(), boundHash(CANONICAL_DOMAIN, frame.canonical()))) {
            throw new IOException("Policy-denial canonical-event hash is mismatched");
        }
        PolicyDenialEvent event = decodeCanonical(frame.canonical());
        if (!event.policyEvaluationId().equals(allocation.policyEvaluationId())) {
            throw new IOException("Policy-denial allocation identity is mismatched");
        }
    }

    private static void validateCompleteMarker(
            Allocation allocation,
            MarkerFrame marker,
            EventFrame primary,
            EventFrame recovery) throws IOException {
        if (marker.state() != FrameState.COMPLETE) {
            return;
        }
        EventFrame selected = marker.selectedOrdinal() == PRIMARY_ORDINAL
                ? primary
                : marker.selectedOrdinal() == RECOVERY_ORDINAL ? recovery : null;
        if (selected == null
                || selected.state() != FrameState.COMPLETE
                || !MessageDigest.isEqual(
                        marker.allocationBinding(),
                        boundHash(ALLOCATION_BINDING_DOMAIN, allocation.bytes()))
                || !MessageDigest.isEqual(
                        marker.eventFrameBinding(),
                        boundHash(EVENT_FRAME_BINDING_DOMAIN, selected.bytes()))) {
            throw new IOException("Policy-denial marker binding is invalid");
        }
    }

    private static void validateRecoveryPath(Extent extent) throws IOException {
        MarkerFrame marker = extent.recoveryMarker();
        if (extent.primaryMarker().state() == FrameState.COMPLETE) {
            throw new IOException("Conflicting policy-denial commit markers");
        }
        if (marker.selectedOrdinal() == PRIMARY_ORDINAL) {
            if (extent.primaryEvent().state() != FrameState.COMPLETE
                    || extent.primaryMarker().state() != FrameState.TORN
                    || extent.recoveryEvent().state() != FrameState.EMPTY) {
                throw new IOException("Illegal primary-event recovery marker");
            }
        } else if (marker.selectedOrdinal() == RECOVERY_ORDINAL) {
            if (extent.primaryEvent().state() != FrameState.TORN
                    || extent.primaryMarker().state() != FrameState.EMPTY
                    || extent.recoveryEvent().state() != FrameState.COMPLETE) {
                throw new IOException("Illegal recovery-event marker");
            }
        } else {
            throw new IOException("Unsupported selected policy-denial event ordinal");
        }
    }

    private static void validatePendingPath(Extent extent) throws IOException {
        if (extent.recoveryMarker().state() == FrameState.TORN) {
            throw new IOException("Policy-denial recovery marker is exhausted");
        }
        if (extent.primaryMarker().state() == FrameState.TORN) {
            if (extent.primaryEvent().state() != FrameState.COMPLETE
                    || extent.recoveryEvent().state() != FrameState.EMPTY) {
                throw new IOException("Illegal torn primary marker state");
            }
            return;
        }
        if (extent.primaryMarker().state() != FrameState.EMPTY) {
            throw new IOException("Illegal primary marker state");
        }
        if (extent.primaryEvent().state() == FrameState.EMPTY
                || extent.primaryEvent().state() == FrameState.COMPLETE) {
            if (extent.recoveryEvent().state() != FrameState.EMPTY) {
                throw new IOException("Recovery event precedes an unusable primary path");
            }
        } else if (extent.primaryEvent().state() == FrameState.TORN) {
            if (extent.recoveryEvent().state() == FrameState.TORN) {
                throw new IOException("Policy-denial recovery event is exhausted");
            }
        }
    }

    private static CommittedEvent committedEvent(Extent extent, MarkerFrame marker)
            throws IOException {
        EventFrame selected = marker.selectedOrdinal() == PRIMARY_ORDINAL
                ? extent.primaryEvent()
                : extent.recoveryEvent();
        return new CommittedEvent(
                decodeCanonical(selected.canonical()),
                selected.canonical(),
                extent.allocation(),
                marker.ordinal(),
                marker.selectedOrdinal());
    }

    private static byte[] encodeCanonical(PolicyDenialEvent event) throws IOException {
        List<String> values = List.of(
                event.type().name(),
                event.policyEvaluationId().token(),
                event.keyHandle().token(),
                event.callerIdentity(),
                event.policyOperation().wireToken(),
                event.policyId().token(),
                event.policyVersion().wireToken(),
                event.denyingRuleIds().stream()
                        .map(PolicyRuleId::token)
                        .reduce((left, right) -> left + ", " + right)
                        .orElse(""),
                event.originalTimestamp().toString(),
                event.outcome().name());
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeShort(CANONICAL_FIELD_NAMES.size());
            for (int index = 0; index < CANONICAL_FIELD_NAMES.size(); index++) {
                writeUtf8(output, CANONICAL_FIELD_NAMES.get(index), MAX_FIELD_NAME_BYTES);
                writeUtf8(output, values.get(index), MAX_FIELD_VALUE_BYTES);
            }
        }
        byte[] canonical = bytes.toByteArray();
        if (canonical.length > MAX_CANONICAL_BYTES) {
            throw new IOException("Canonical policy-denial event exceeds its bound");
        }
        return canonical;
    }

    private static PolicyDenialEvent decodeCanonical(byte[] canonical) throws IOException {
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(canonical))) {
            if (input.readUnsignedShort() != CANONICAL_FIELD_NAMES.size()) {
                throw new IOException("Canonical policy-denial field count is invalid");
            }
            List<String> values = new ArrayList<>(CANONICAL_FIELD_NAMES.size());
            for (String expectedName : CANONICAL_FIELD_NAMES) {
                String name = readUtf8(input, MAX_FIELD_NAME_BYTES);
                if (!name.equals(expectedName)) {
                    throw new IOException("Canonical policy-denial field order is invalid");
                }
                values.add(readUtf8(input, MAX_FIELD_VALUE_BYTES));
            }
            if (input.available() != 0
                    || !values.get(0).equals(PolicyAuditEventType.POLICY_DENIED_OPERATION.name())
                    || !values.get(9).equals(PolicyDenialOutcome.DENIED.name())) {
                throw new IOException("Canonical policy-denial event has unsupported fields");
            }
            List<PolicyRuleId> ruleIds = values.get(7).isEmpty()
                    ? List.of()
                    : Arrays.stream(values.get(7).split(", ", -1))
                            .map(PolicyRuleId::new)
                            .toList();
            PolicyDenialEvent event = new PolicyDenialEvent(
                    new PolicyEvaluationId(values.get(1)),
                    new KeyHandle(values.get(2)),
                    values.get(3),
                    PolicyOperation.fromWireToken(values.get(4)),
                    new PolicyId(values.get(5)),
                    PolicyVersion.fromWireToken(values.get(6)),
                    ruleIds,
                    Instant.parse(values.get(8)));
            if (!MessageDigest.isEqual(canonical, encodeCanonical(event))) {
                throw new IOException("Policy-denial event is not canonically encoded");
            }
            return event;
        } catch (EOFException
                | DateTimeParseException
                | IllegalArgumentException failure) {
            throw new IOException("Canonical policy-denial event is invalid", failure);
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
                // Validate a concurrently created directory below.
            }
            if (created && directory.getParent() != null) {
                durability.forceDirectory(directory.getParent());
            }
        }
        BasicFileAttributes attributes = readAttributes(directory);
        if (!attributes.isDirectory() || attributes.isSymbolicLink()) {
            throw new IOException("Policy-denial outbox directory is unsafe");
        }
        Files.setPosixFilePermissions(directory, DIRECTORY_PERMISSIONS);
        durability.requirePosixInspection(directory);
        var posix = Files.readAttributes(
                directory,
                java.nio.file.attribute.PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !durability.ownerMatchesProcess(posix.owner(), processOwner)) {
            throw new IOException("Policy-denial outbox directory is not owner-only");
        }
    }

    private void ensureDurableOutbox() throws IOException {
        boolean created = false;
        try {
            Files.createFile(outbox, PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS));
            created = true;
        } catch (FileAlreadyExistsException ignored) {
            // Validate the existing outbox below.
        }
        verifyOutboxBoundary();
        if (created) {
            try (FileChannel channel = openOutbox(StandardOpenOption.WRITE);
                    var ignored = channel.lock()) {
                ByteBuffer header = ByteBuffer.allocate(HEADER_BYTES)
                        .putInt(MAGIC)
                        .putShort(FORMAT_VERSION)
                        .putShort(HEADER_BYTES)
                        .flip();
                durability.writeAllocation(channel, 0L, header);
                durability.forceAllocation(channel, 0L);
            }
            durability.forceDirectory(directory);
        }
    }

    private FileChannel openOutbox(StandardOpenOption... options) throws IOException {
        durability.requireStableIdentityInspection(outbox);
        BasicFileAttributes before = readAttributes(outbox);
        Set<OpenOption> noFollow = new HashSet<>(Arrays.asList(options));
        noFollow.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(outbox, noFollow);
        BasicFileAttributes after = readAttributes(outbox);
        if (before.fileKey() == null || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new IOException("Policy-denial outbox identity changed");
        }
        return channel;
    }

    private void verifyOutboxBoundary() throws IOException {
        BasicFileAttributes attributes = readAttributes(outbox);
        durability.requirePosixInspection(outbox);
        var posix = Files.readAttributes(
                outbox,
                java.nio.file.attribute.PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        durability.requireHardlinkCountInspection(outbox);
        Object linkCount = Files.getAttribute(outbox, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()
                || attributes.isSymbolicLink()
                || !posix.permissions().equals(FILE_PERMISSIONS)
                || !durability.ownerMatchesProcess(posix.owner(), processOwner)
                || !(linkCount instanceof Number count)
                || count.longValue() != 1L) {
            throw new IOException("Policy-denial outbox boundary is unsafe");
        }
    }

    private UserPrincipal resolveProcessOwner() {
        try {
            String user = ProcessHandle.current().info().user()
                    .orElseThrow(() -> new IOException("KMS process owner is unavailable"));
            return directory.getFileSystem()
                    .getUserPrincipalLookupService()
                    .lookupPrincipalByName(user);
        } catch (IOException | SecurityException | UnsupportedOperationException failure) {
            throw new PolicyDenialAuditCommitFailureException();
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

    private static ByteBuffer readExact(FileChannel channel, long offset, int length)
            throws IOException {
        ByteBuffer target = ByteBuffer.allocate(length);
        channel.position(offset);
        while (target.hasRemaining()) {
            if (channel.read(target) < 0) {
                throw new EOFException("Policy-denial outbox ended unexpectedly");
            }
        }
        return target.flip();
    }

    private static byte[] readAvailable(FileChannel channel, long offset, int maximum)
            throws IOException {
        long available = channel.size() - offset;
        if (available <= 0L) {
            return new byte[0];
        }
        return readExact(channel, offset, (int) Math.min(available, maximum)).array();
    }

    private static void writeUtf8(DataOutputStream output, String value, int maximum)
            throws IOException {
        try {
            ByteBuffer strict = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(Objects.requireNonNull(value, "value")));
            byte[] encoded = new byte[strict.remaining()];
            strict.get(encoded);
            if (encoded.length > maximum) {
                throw new IOException("Canonical policy-denial field exceeds its bound");
            }
            output.writeShort(encoded.length);
            output.write(encoded);
        } catch (CharacterCodingException failure) {
            throw new IOException("Canonical policy-denial field is not strict UTF-8", failure);
        }
    }

    private static String readUtf8(DataInputStream input, int maximum) throws IOException {
        int length = input.readUnsignedShort();
        if (length > maximum) {
            throw new IOException("Canonical policy-denial field exceeds its bound");
        }
        byte[] encoded = input.readNBytes(length);
        if (encoded.length != length) {
            throw new EOFException("Canonical policy-denial field is truncated");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded))
                    .toString();
        } catch (CharacterCodingException failure) {
            throw new IOException("Canonical policy-denial field is not UTF-8", failure);
        }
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

    private static void requireZeroes(byte[] value, int start, int end) throws IOException {
        if (!allZero(value, start, end)) {
            throw new IOException("Policy-denial reserved bytes are not zero");
        }
    }

    private static boolean allZero(byte[] value) {
        return allZero(value, 0, value.length);
    }

    private static boolean allZero(byte[] value, int start, int end) {
        for (int index = start; index < end; index++) {
            if (value[index] != 0) {
                return false;
            }
        }
        return true;
    }

    private record CommittedEvent(
            PolicyDenialEvent event,
            byte[] canonical,
            Allocation allocation,
            int markerOrdinal,
            int selectedOrdinal) {
    }

    private record ParsedOutbox(
            List<CommittedEvent> events,
            List<Allocation> allocations,
            Extent pendingExtent,
            long nextExtentOffset) {
    }

    private record Allocation(
            long offset,
            int ordinal,
            PolicyEvaluationId policyEvaluationId,
            byte[] canonicalHash,
            byte[] bytes) {
    }

    private record Extent(
            Allocation allocation,
            EventFrame primaryEvent,
            MarkerFrame primaryMarker,
            EventFrame recoveryEvent,
            MarkerFrame recoveryMarker) {
    }

    private enum FrameState {
        EMPTY,
        COMPLETE,
        TORN,
        CORRUPT
    }

    private record EventFrame(
            FrameState state,
            int ordinal,
            byte[] canonicalHash,
            byte[] canonical,
            byte[] bytes) {
        private static EventFrame empty() {
            return new EventFrame(FrameState.EMPTY, -1, null, null, new byte[0]);
        }

        private static EventFrame complete(
                int ordinal,
                byte[] canonicalHash,
                byte[] canonical,
                byte[] bytes) {
            return new EventFrame(
                    FrameState.COMPLETE, ordinal, canonicalHash, canonical, bytes);
        }

        private static EventFrame torn(byte[] bytes) {
            return new EventFrame(FrameState.TORN, -1, null, null, bytes);
        }

        private static EventFrame corrupt(byte[] bytes) {
            return new EventFrame(FrameState.CORRUPT, -1, null, null, bytes);
        }
    }

    private record MarkerFrame(
            FrameState state,
            int ordinal,
            int selectedOrdinal,
            byte[] allocationBinding,
            byte[] eventFrameBinding,
            byte[] bytes) {
        private static MarkerFrame empty() {
            return new MarkerFrame(FrameState.EMPTY, -1, -1, null, null, new byte[0]);
        }

        private static MarkerFrame complete(
                int ordinal,
                int selectedOrdinal,
                byte[] allocationBinding,
                byte[] eventFrameBinding,
                byte[] bytes) {
            return new MarkerFrame(
                    FrameState.COMPLETE,
                    ordinal,
                    selectedOrdinal,
                    allocationBinding,
                    eventFrameBinding,
                    bytes);
        }

        private static MarkerFrame torn(byte[] bytes) {
            return new MarkerFrame(FrameState.TORN, -1, -1, null, null, bytes);
        }

        private static MarkerFrame corrupt(byte[] bytes) {
            return new MarkerFrame(FrameState.CORRUPT, -1, -1, null, null, bytes);
        }
    }
}
