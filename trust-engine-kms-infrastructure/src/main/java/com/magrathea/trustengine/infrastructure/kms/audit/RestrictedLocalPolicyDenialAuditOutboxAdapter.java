package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.audit.PolicyEvaluationIdConflictException;
import com.magrathea.trustengine.infrastructure.kms.audit.events.PolicyDenialOutboxDurability;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.io.EOFException;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.channels.FileLock;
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
import java.security.MessageDigest;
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
    public static final int MAX_CANONICAL_BYTES = PolicyDenialRecordSerializer.MAX_CANONICAL_BYTES;
    public static final int EXTENT_BYTES = PolicyDenialRecordSerializer.EXTENT_BYTES;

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
    private final PolicyDenialRecordSerializer serializer;
    private final PolicyDenialSegmentManager segmentManager;

    public RestrictedLocalPolicyDenialAuditOutboxAdapter(Path directory) {
        this(directory, new FileChannelPolicyDenialOutboxDurability());
    }

    public RestrictedLocalPolicyDenialAuditOutboxAdapter(
            Path directory,
            PolicyDenialOutboxDurability durability) {
        this.directory = Objects.requireNonNull(directory, "directory")
                .toAbsolutePath()
                .normalize();
        this.outbox = this.directory.resolve(FILE_NAME);
        this.durability = Objects.requireNonNull(durability, "durability");
        this.processLock = PROCESS_LOCKS.computeIfAbsent(
                outbox, ignored -> new ReentrantLock());
        this.processOwner = resolveProcessOwner();
        this.serializer = new PolicyDenialRecordSerializer();
        this.segmentManager = new PolicyDenialSegmentManager(this.serializer);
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
        byte[] canonicalHash = serializer.boundHash(
                PolicyDenialRecordSerializer.CANONICAL_DOMAIN, canonical);

        processLock.lock();
        try (FileChannel channel = openOutbox(
                        StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            PolicyDenialSegmentManager.Allocation existing =
                    parsed.allocations().stream()
                            .filter(candidate -> candidate.policyEvaluationId()
                                    .equals(exactEvent.policyEvaluationId()))
                            .findFirst()
                            .orElse(null);
            if (existing != null && !MessageDigest.isEqual(
                    existing.canonicalHash(), canonicalHash)) {
                throw new PolicyEvaluationIdConflictException();
            }
            PolicyDenialSegmentManager.CommittedEvent committed =
                    parsed.events().stream()
                            .filter(candidate -> candidate.event()
                                    .policyEvaluationId()
                                    .equals(exactEvent.policyEvaluationId()))
                            .findFirst()
                            .orElse(null);
            if (committed != null) {
                if (unavailableUntilReopen.contains(
                        exactEvent.policyEvaluationId())) {
                    throw new PolicyDenialAuditCommitFailureException();
                }
                return;
            }
            if (unavailableUntilReopen.contains(
                    exactEvent.policyEvaluationId())) {
                throw new PolicyDenialAuditCommitFailureException();
            }

            PolicyDenialSegmentManager.Extent pending = parsed.pendingExtent();
            if (pending != null && !pending.allocation().policyEvaluationId()
                    .equals(exactEvent.policyEvaluationId())) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            PolicyDenialSegmentManager.Allocation allocation = pending == null
                    ? allocateExtent(
                            channel,
                            parsed.nextExtentOffset(),
                            parsed.allocations().size(),
                            exactEvent.policyEvaluationId(),
                            canonicalHash)
                    : pending.allocation();
            if (pending == null
                    || pending.primaryEvent().state()
                            == PolicyDenialSegmentManager.FrameState.EMPTY) {
                byte[] primary = serializer.encodeEventFrame(
                        PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                        canonical, canonicalHash);
                writeAndForceEvent(
                        channel,
                        allocation.offset()
                                + PolicyDenialRecordSerializer.PRIMARY_EVENT_OFFSET,
                        primary,
                        exactEvent.policyEvaluationId());
                writeAndForceMarker(
                        channel,
                        allocation,
                        PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                        PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                        primary,
                        exactEvent.policyEvaluationId());
            } else if (pending.primaryEvent().state()
                            == PolicyDenialSegmentManager.FrameState.COMPLETE
                    && pending.primaryMarker().state()
                            == PolicyDenialSegmentManager.FrameState.EMPTY) {
                writeAndForceMarker(
                        channel,
                        allocation,
                        PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                        PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                        pending.primaryEvent().bytes(),
                        exactEvent.policyEvaluationId());
            } else if (pending.primaryEvent().state()
                            == PolicyDenialSegmentManager.FrameState.TORN
                    && pending.primaryMarker().state()
                            == PolicyDenialSegmentManager.FrameState.EMPTY
                    && pending.recoveryEvent().state()
                            == PolicyDenialSegmentManager.FrameState.EMPTY) {
                byte[] recovery = serializer.encodeEventFrame(
                        PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                        canonical, canonicalHash);
                writeAndForceEvent(
                        channel,
                        allocation.offset()
                                + PolicyDenialRecordSerializer.RECOVERY_EVENT_OFFSET,
                        recovery,
                        exactEvent.policyEvaluationId());
                writeAndForceMarker(
                        channel,
                        allocation,
                        PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                        PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                        recovery,
                        exactEvent.policyEvaluationId());
            } else if (pending.primaryEvent().state()
                            == PolicyDenialSegmentManager.FrameState.COMPLETE
                    && pending.primaryMarker().state()
                            == PolicyDenialSegmentManager.FrameState.TORN
                    && pending.recoveryMarker().state()
                            == PolicyDenialSegmentManager.FrameState.EMPTY) {
                writeAndForceMarker(
                        channel,
                        allocation,
                        PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                        PolicyDenialSegmentManager.PRIMARY_ORDINAL,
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

    public void recoverPending(PolicyDenialEvent event) {
        PolicyDenialEvent exactEvent = Objects.requireNonNull(event, "event");
        byte[] canonical = canonicalOrFail(exactEvent);
        byte[] canonicalHash = serializer.boundHash(
                PolicyDenialRecordSerializer.CANONICAL_DOMAIN, canonical);
        processLock.lock();
        try (FileChannel channel = openOutbox(
                        StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            PolicyDenialSegmentManager.Extent pending = parsed.pendingExtent();
            if (pending == null || !pending.allocation().policyEvaluationId()
                    .equals(exactEvent.policyEvaluationId())) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            if (!MessageDigest.isEqual(
                    pending.allocation().canonicalHash(), canonicalHash)) {
                throw new PolicyEvaluationIdConflictException();
            }
            if (pending.primaryEvent().state()
                            != PolicyDenialSegmentManager.FrameState.TORN
                    || pending.primaryMarker().state()
                            != PolicyDenialSegmentManager.FrameState.EMPTY
                    || pending.recoveryEvent().state()
                            != PolicyDenialSegmentManager.FrameState.EMPTY
                    || pending.recoveryMarker().state()
                            != PolicyDenialSegmentManager.FrameState.EMPTY) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            byte[] recovery = serializer.encodeEventFrame(
                    PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                    canonical, canonicalHash);
            writeAndForceEvent(
                    channel,
                    pending.allocation().offset()
                            + PolicyDenialRecordSerializer.RECOVERY_EVENT_OFFSET,
                    recovery,
                    exactEvent.policyEvaluationId());
            writeAndForceMarker(
                    channel,
                    pending.allocation(),
                    PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                    PolicyDenialSegmentManager.RECOVERY_ORDINAL,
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
            return new PolicyDenialRecordSerializer().encodeCanonical(event);
        } catch (IOException failure) {
            throw new PolicyDenialAuditCommitFailureException();
        }
    }

    @Override
    public Optional<PolicyDenialEvent> findCommitted(
            PolicyEvaluationId policyEvaluationId) {
        Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        return readCommittedRecords().stream()
                .map(PolicyDenialSegmentManager.CommittedEvent::event)
                .filter(event -> event.policyEvaluationId()
                        .equals(policyEvaluationId))
                .findFirst();
    }

    public List<PolicyDenialEvent> readCommitted() {
        return readCommittedRecords().stream()
                .map(PolicyDenialSegmentManager.CommittedEvent::event)
                .toList();
    }

    public byte[] canonicalSerialization(PolicyEvaluationId policyEvaluationId) {
        Objects.requireNonNull(policyEvaluationId, "policyEvaluationId");
        return readCommittedRecords().stream()
                .filter(committed -> committed.event().policyEvaluationId()
                        .equals(policyEvaluationId))
                .map(PolicyDenialSegmentManager.CommittedEvent::canonical)
                .map(bytes -> bytes.clone())
                .findFirst()
                .orElseThrow(PolicyDenialAuditCommitFailureException::new);
    }

    public Path outboxPath() {
        return outbox;
    }

    private List<PolicyDenialSegmentManager.CommittedEvent> readCommittedRecords() {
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

    // --- Parsing ---

    private ParsedOutbox parse(FileChannel channel) throws IOException {
        verifyOutboxBoundary();
        long size = channel.size();
        if (size < PolicyDenialRecordSerializer.HEADER_BYTES
                || size > MAX_OUTBOX_BYTES) {
            throw new IOException(
                    "Policy-denial outbox size is outside bounds");
        }
        ByteBuffer header = PolicyDenialRecordSerializer.readExact(
                channel, 0L, PolicyDenialRecordSerializer.HEADER_BYTES);
        if (header.getInt() != PolicyDenialRecordSerializer.MAGIC
                || header.getShort()
                        != PolicyDenialRecordSerializer.FORMAT_VERSION
                || header.getShort()
                        != PolicyDenialRecordSerializer.HEADER_BYTES) {
            throw new IOException(
                    "Unsupported policy-denial outbox header");
        }

        List<PolicyDenialSegmentManager.CommittedEvent> committed =
                new ArrayList<>();
        List<PolicyDenialSegmentManager.Allocation> allocations =
                new ArrayList<>();
        Set<PolicyEvaluationId> identities = new HashSet<>();
        PolicyDenialSegmentManager.Extent pending = null;
        long extentOffset = PolicyDenialRecordSerializer.HEADER_BYTES;
        int extentOrdinal = 0;
        while (size > extentOffset) {
            if (size < extentOffset
                    + PolicyDenialRecordSerializer.ALLOCATION_BYTES) {
                throw new IOException(
                        "Policy-denial allocation is torn");
            }
            byte[] allocationBytes = PolicyDenialRecordSerializer.readExact(
                            channel, extentOffset,
                            PolicyDenialRecordSerializer.ALLOCATION_BYTES)
                    .array();
            PolicyDenialSegmentManager.Allocation allocation =
                    serializer.decodeAllocation(
                            extentOffset, extentOrdinal, allocationBytes);
            if (!identities.add(allocation.policyEvaluationId())) {
                throw new IOException(
                        "Duplicate PolicyEvaluationId allocation");
            }
            allocations.add(allocation);

            PolicyDenialSegmentManager.EventFrame primaryEvent =
                    serializer.probeEventFrame(
                            channel,
                            extentOffset
                                    + PolicyDenialRecordSerializer.PRIMARY_EVENT_OFFSET,
                            PolicyDenialSegmentManager.PRIMARY_ORDINAL);
            PolicyDenialSegmentManager.MarkerFrame primaryMarker =
                    serializer.probeMarkerFrame(
                            channel,
                            extentOffset
                                    + PolicyDenialRecordSerializer.PRIMARY_MARKER_OFFSET,
                            PolicyDenialSegmentManager.PRIMARY_ORDINAL);
            PolicyDenialSegmentManager.EventFrame recoveryEvent =
                    serializer.probeEventFrame(
                            channel,
                            extentOffset
                                    + PolicyDenialRecordSerializer.RECOVERY_EVENT_OFFSET,
                            PolicyDenialSegmentManager.RECOVERY_ORDINAL);
            PolicyDenialSegmentManager.MarkerFrame recoveryMarker =
                    serializer.probeMarkerFrame(
                            channel,
                            extentOffset
                                    + PolicyDenialRecordSerializer.RECOVERY_MARKER_OFFSET,
                            PolicyDenialSegmentManager.RECOVERY_ORDINAL);
            PolicyDenialSegmentManager.Extent extent =
                    new PolicyDenialSegmentManager.Extent(
                            allocation,
                            primaryEvent,
                            primaryMarker,
                            recoveryEvent,
                            recoveryMarker);
            segmentManager.rejectCorruptFrames(extent);
            segmentManager.validateCompleteEvent(allocation, primaryEvent);
            segmentManager.validateCompleteEvent(allocation, recoveryEvent);
            segmentManager.validateCompleteMarker(
                    allocation, primaryMarker, primaryEvent, recoveryEvent);
            segmentManager.validateCompleteMarker(
                    allocation, recoveryMarker, primaryEvent, recoveryEvent);

            if (primaryMarker.state()
                    == PolicyDenialSegmentManager.FrameState.COMPLETE) {
                if (recoveryEvent.state()
                        != PolicyDenialSegmentManager.FrameState.EMPTY
                        || recoveryMarker.state()
                                != PolicyDenialSegmentManager.FrameState.EMPTY
                        || primaryMarker.selectedOrdinal()
                                != PolicyDenialSegmentManager.PRIMARY_ORDINAL) {
                    throw new IOException(
                            "Recovery data follows a committed primary path");
                }
                committed.add(segmentManager.committedEvent(
                        extent, primaryMarker));
            } else if (recoveryMarker.state()
                    == PolicyDenialSegmentManager.FrameState.COMPLETE) {
                segmentManager.validateRecoveryPath(extent);
                committed.add(segmentManager.committedEvent(
                        extent, recoveryMarker));
            } else {
                segmentManager.validatePendingPath(extent);
                if (pending != null
                        || size > extentOffset
                                + PolicyDenialRecordSerializer.EXTENT_BYTES) {
                    throw new IOException(
                            "Data follows an unfinished policy-denial extent");
                }
                pending = extent;
                break;
            }
            extentOffset += PolicyDenialRecordSerializer.EXTENT_BYTES;
            extentOrdinal++;
        }
        long nextOffset = pending == null
                ? PolicyDenialRecordSerializer.HEADER_BYTES
                        + (long) allocations.size()
                                * PolicyDenialRecordSerializer.EXTENT_BYTES
                : pending.allocation().offset()
                        + PolicyDenialRecordSerializer.EXTENT_BYTES;
        return new ParsedOutbox(
                List.copyOf(committed),
                List.copyOf(allocations),
                pending,
                nextOffset);
    }

    private void recoverOnReopen(
            FileChannel channel, ParsedOutbox parsed) throws IOException {
        for (PolicyDenialSegmentManager.CommittedEvent committed :
                parsed.events()) {
            long markerOffset = committed.allocation().offset()
                    + (committed.markerOrdinal()
                            == PolicyDenialSegmentManager.PRIMARY_ORDINAL
                            ? PolicyDenialRecordSerializer.PRIMARY_MARKER_OFFSET
                            : PolicyDenialRecordSerializer.RECOVERY_MARKER_OFFSET);
            durability.forceCommitMarker(channel, markerOffset);
        }
        PolicyDenialSegmentManager.Extent pending = parsed.pendingExtent();
        if (pending == null) {
            return;
        }
        PolicyDenialSegmentManager.Allocation allocation =
                pending.allocation();
        durability.forceAllocation(channel, allocation.offset());
        if (pending.primaryEvent().state()
                == PolicyDenialSegmentManager.FrameState.COMPLETE
                && pending.primaryMarker().state()
                        == PolicyDenialSegmentManager.FrameState.EMPTY) {
            long eventOffset = allocation.offset()
                    + PolicyDenialRecordSerializer.PRIMARY_EVENT_OFFSET;
            durability.forceEvent(channel, eventOffset);
            writeAndForceMarker(
                    channel,
                    allocation,
                    PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                    PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                    pending.primaryEvent().bytes(),
                    allocation.policyEvaluationId());
        } else if (pending.primaryEvent().state()
                == PolicyDenialSegmentManager.FrameState.TORN
                && pending.recoveryEvent().state()
                        == PolicyDenialSegmentManager.FrameState.COMPLETE) {
            long eventOffset = allocation.offset()
                    + PolicyDenialRecordSerializer.RECOVERY_EVENT_OFFSET;
            durability.forceEvent(channel, eventOffset);
            writeAndForceMarker(
                    channel,
                    allocation,
                    PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                    PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                    pending.recoveryEvent().bytes(),
                    allocation.policyEvaluationId());
        } else if (pending.primaryEvent().state()
                == PolicyDenialSegmentManager.FrameState.COMPLETE
                && pending.primaryMarker().state()
                        == PolicyDenialSegmentManager.FrameState.TORN) {
            writeAndForceMarker(
                    channel,
                    allocation,
                    PolicyDenialSegmentManager.RECOVERY_ORDINAL,
                    PolicyDenialSegmentManager.PRIMARY_ORDINAL,
                    pending.primaryEvent().bytes(),
                    allocation.policyEvaluationId());
        }
    }

    // --- Allocation and writes ---

    private PolicyDenialSegmentManager.Allocation allocateExtent(
            FileChannel channel,
            long offset,
            int ordinal,
            PolicyEvaluationId policyEvaluationId,
            byte[] canonicalHash) throws IOException {
        if (offset > MAX_OUTBOX_BYTES
                - PolicyDenialRecordSerializer.EXTENT_BYTES) {
            throw new PolicyDenialAuditCommitFailureException();
        }
        byte[] bytes = serializer.encodeAllocation(
                ordinal, policyEvaluationId, canonicalHash);
        durability.writeAllocation(
                channel, offset, ByteBuffer.wrap(bytes));
        durability.forceAllocation(channel, offset);
        return new PolicyDenialSegmentManager.Allocation(
                offset, ordinal, policyEvaluationId, canonicalHash, bytes);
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
            PolicyDenialSegmentManager.Allocation allocation,
            int markerOrdinal,
            int selectedOrdinal,
            byte[] eventFrame,
            PolicyEvaluationId identity) throws IOException {
        long offset = allocation.offset()
                + (markerOrdinal
                        == PolicyDenialSegmentManager.PRIMARY_ORDINAL
                        ? PolicyDenialRecordSerializer.PRIMARY_MARKER_OFFSET
                        : PolicyDenialRecordSerializer.RECOVERY_MARKER_OFFSET);
        byte[] marker = serializer.encodeCommitMarker(
                markerOrdinal, selectedOrdinal,
                allocation.bytes(), eventFrame);
        try {
            durability.writeCommitMarker(
                    channel, offset, ByteBuffer.wrap(marker));
            durability.forceCommitMarker(channel, offset);
        } catch (IOException failure) {
            unavailableUntilReopen.add(identity);
            throw failure;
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
                    "Policy-denial outbox directory is unsafe");
        }
        Files.setPosixFilePermissions(directory, DIRECTORY_PERMISSIONS);
        durability.requirePosixInspection(directory);
        var posix = Files.readAttributes(
                directory,
                PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !durability.ownerMatchesProcess(
                        posix.owner(), processOwner)) {
            throw new IOException(
                    "Policy-denial outbox directory is not owner-only");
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
                ByteBuffer header = ByteBuffer.allocate(
                                PolicyDenialRecordSerializer.HEADER_BYTES)
                        .putInt(PolicyDenialRecordSerializer.MAGIC)
                        .putShort(PolicyDenialRecordSerializer.FORMAT_VERSION)
                        .putShort(PolicyDenialRecordSerializer.HEADER_BYTES)
                        .flip();
                durability.writeAllocation(channel, 0L, header);
                durability.forceAllocation(channel, 0L);
            }
            durability.forceDirectory(directory);
        }
    }

    private FileChannel openOutbox(StandardOpenOption... options)
            throws IOException {
        durability.requireStableIdentityInspection(outbox);
        BasicFileAttributes before = readAttributes(outbox);
        Set<OpenOption> noFollow = new HashSet<>(Arrays.asList(options));
        noFollow.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel channel = FileChannel.open(outbox, noFollow);
        BasicFileAttributes after = readAttributes(outbox);
        if (before.fileKey() == null
                || !before.fileKey().equals(after.fileKey())) {
            channel.close();
            throw new IOException(
                    "Policy-denial outbox identity changed");
        }
        return channel;
    }

    private void verifyOutboxBoundary() throws IOException {
        BasicFileAttributes attributes = readAttributes(outbox);
        durability.requirePosixInspection(outbox);
        var posix = Files.readAttributes(
                outbox,
                PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        durability.requireHardlinkCountInspection(outbox);
        Object linkCount = Files.getAttribute(
                outbox, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()
                || attributes.isSymbolicLink()
                || !posix.permissions().equals(FILE_PERMISSIONS)
                || !durability.ownerMatchesProcess(
                        posix.owner(), processOwner)
                || !(linkCount instanceof Number count)
                || count.longValue() != 1L) {
            throw new IOException(
                    "Policy-denial outbox boundary is unsafe");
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
        } catch (IOException | SecurityException
                | UnsupportedOperationException failure) {
            throw new PolicyDenialAuditCommitFailureException();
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

    // --- Internal records ---

    private record ParsedOutbox(
            List<PolicyDenialSegmentManager.CommittedEvent> events,
            List<PolicyDenialSegmentManager.Allocation> allocations,
            PolicyDenialSegmentManager.Extent pendingExtent,
            long nextExtentOffset) {
    }
}
