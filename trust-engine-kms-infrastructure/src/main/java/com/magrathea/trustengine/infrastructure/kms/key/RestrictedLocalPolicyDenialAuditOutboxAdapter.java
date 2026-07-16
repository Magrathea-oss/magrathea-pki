package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.PolicyDenialAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.key.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.key.PolicyEvaluationIdConflictException;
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
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Owner-only restricted local durable outbox for canonical policy-denial events.
 *
 * <p>Each identity receives immutable allocation, event, and commit-marker regions. Event bytes
 * are forced before a commit marker is written. A failed or torn event force therefore leaves
 * preserved pending evidence rather than a visible committed event; no byte range is truncated,
 * replaced, or rewritten.</p>
 *
 * <p>This local outbox is not WORM storage, an authenticated archive, policy or administration
 * persistence, hostile-filesystem protection, or external immutable assurance.</p>
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-KEY-AUDIT-004, ADR-0012; {@code
 * features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalPolicyDenialAuditOutboxAdapter
        implements PolicyDenialAuditPort {
    public static final String FILE_NAME = "policy-denial-audit-outbox-v1.bin";
    public static final long MAX_OUTBOX_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_CANONICAL_BYTES = 4096;

    private static final int MAGIC = 0x4d504441; // MPDA
    private static final int ALLOCATION_MAGIC = 0x50414c43; // PALC
    private static final int COMMIT_MAGIC = 0x50434d54; // PCMT
    private static final short FORMAT_VERSION = 1;
    private static final short HEADER_BYTES = 8;
    private static final short ALLOCATION_VERSION = 1;
    private static final short COMMIT_VERSION = 1;
    private static final int CHECKSUM_BYTES = 32;
    private static final int ALLOCATION_BYTES = 128;
    private static final int SEGMENT_BYTES = 4096;
    private static final int COMMIT_MARKER_BYTES = 128;
    private static final int SEGMENT_OFFSET = ALLOCATION_BYTES;
    private static final int COMMIT_OFFSET = SEGMENT_OFFSET + SEGMENT_BYTES;
    private static final int SLOT_BYTES = COMMIT_OFFSET + COMMIT_MARKER_BYTES;
    private static final int POLICY_EVALUATION_ID_BYTES = 22;
    private static final int MAX_FIELD_NAME_BYTES = 32;
    private static final int MAX_FIELD_VALUE_BYTES = 2048;
    private static final byte[] ALLOCATION_DOMAIN =
            "MAG_POLICY_DENIAL_ALLOCATION_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEGMENT_DOMAIN =
            "MAG_POLICY_DENIAL_CANONICAL_EVENT_V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COMMIT_DOMAIN =
            "MAG_POLICY_DENIAL_COMMIT_V1".getBytes(StandardCharsets.US_ASCII);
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
    private final Set<PolicyEvaluationId> unacknowledgedCommitMarkers =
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
                parse(channel);
                // Reopening establishes any complete marker whose earlier force outcome was unknown.
                durability.forceCommitMarker(channel);
            }
        } catch (IOException failure) {
            throw new PolicyDenialAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
    }

    @Override
    public void commitOnce(PolicyDenialEvent event) {
        PolicyDenialEvent exactEvent = Objects.requireNonNull(event, "event");
        byte[] canonical;
        try {
            canonical = encodeCanonical(exactEvent);
        } catch (IOException failure) {
            throw new PolicyDenialAuditCommitFailureException();
        }

        processLock.lock();
        try (FileChannel channel = openOutbox(
                        StandardOpenOption.READ, StandardOpenOption.WRITE);
                var ignored = channel.lock()) {
            ParsedOutbox parsed = parse(channel);
            CommittedEvent committed = parsed.events().stream()
                    .filter(candidate -> candidate.event().policyEvaluationId()
                            .equals(exactEvent.policyEvaluationId()))
                    .findFirst()
                    .orElse(null);
            if (committed != null) {
                if (!MessageDigest.isEqual(committed.canonical(), canonical)) {
                    throw new PolicyEvaluationIdConflictException();
                }
                if (unacknowledgedCommitMarkers.contains(exactEvent.policyEvaluationId())) {
                    durability.forceCommitMarker(channel);
                    unacknowledgedCommitMarkers.remove(exactEvent.policyEvaluationId());
                }
                return;
            }

            Slot pending = parsed.pendingSlot();
            if (pending != null && !pending.policyEvaluationId()
                    .equals(exactEvent.policyEvaluationId())) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            Slot slot = pending == null
                    ? allocateSlot(channel, parsed.nextSlotOffset(), exactEvent.policyEvaluationId())
                    : pending;
            SegmentProbe segment = probeSegment(channel, slot.offset() + SEGMENT_OFFSET);
            if (segment.state() == SegmentState.COMPLETE) {
                if (!MessageDigest.isEqual(segment.canonical(), canonical)) {
                    throw new PolicyEvaluationIdConflictException();
                }
                durability.forceEvent(channel);
            } else if (segment.state() == SegmentState.EMPTY) {
                writeAndForceEvent(channel, slot.offset() + SEGMENT_OFFSET, canonical);
            } else {
                throw new PolicyDenialAuditCommitFailureException();
            }

            byte[] marker = encodeCommitMarker(slot.allocation(), canonical);
            channel.position(slot.offset() + COMMIT_OFFSET);
            durability.writeCommitMarker(channel, ByteBuffer.wrap(marker));
            try {
                durability.forceCommitMarker(channel);
                unacknowledgedCommitMarkers.remove(exactEvent.policyEvaluationId());
            } catch (IOException failure) {
                unacknowledgedCommitMarkers.add(exactEvent.policyEvaluationId());
                throw failure;
            }
        } catch (PolicyEvaluationIdConflictException
                | PolicyDenialAuditCommitFailureException failure) {
            throw failure;
        } catch (IOException failure) {
            throw new PolicyDenialAuditCommitFailureException();
        } finally {
            processLock.unlock();
        }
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
            ParsedOutbox parsed = parse(channel);
            if (parsed.events().stream().anyMatch(committed -> unacknowledgedCommitMarkers
                    .contains(committed.event().policyEvaluationId()))) {
                throw new PolicyDenialAuditCommitFailureException();
            }
            return parsed.events();
        } catch (IOException failure) {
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
        Set<PolicyEvaluationId> identities = new HashSet<>();
        Slot pending = null;
        long slotOffset = HEADER_BYTES;
        while (size > slotOffset) {
            if (size < slotOffset + ALLOCATION_BYTES) {
                throw new IOException("Policy-denial allocation is torn");
            }
            byte[] allocation = readExact(channel, slotOffset, ALLOCATION_BYTES).array();
            PolicyEvaluationId identity = decodeAllocation(allocation);
            if (!identities.add(identity)) {
                throw new IOException("Duplicate PolicyEvaluationId allocation");
            }
            SegmentProbe segment = probeSegment(channel, slotOffset + SEGMENT_OFFSET);
            MarkerProbe marker = probeMarker(channel, slotOffset + COMMIT_OFFSET);
            if (marker.state() == MarkerState.VALID) {
                if (segment.state() != SegmentState.COMPLETE
                        || !MessageDigest.isEqual(
                                marker.allocationBinding(), boundHash(ALLOCATION_DOMAIN, allocation))
                        || !MessageDigest.isEqual(
                                marker.segmentBinding(), boundHash(SEGMENT_DOMAIN, segment.canonical()))) {
                    throw new IOException("Policy-denial commit binding is invalid");
                }
                PolicyDenialEvent event = decodeCanonical(segment.canonical());
                if (!event.policyEvaluationId().equals(identity)) {
                    throw new IOException("Policy-denial allocation identity is mismatched");
                }
                committed.add(new CommittedEvent(event, segment.canonical()));
                slotOffset += SLOT_BYTES;
            } else if (marker.state() == MarkerState.EMPTY) {
                if (pending != null || size > slotOffset + SLOT_BYTES) {
                    throw new IOException("Data follows an uncommitted policy-denial slot");
                }
                if (segment.state() == SegmentState.COMPLETE) {
                    PolicyDenialEvent event = decodeCanonical(segment.canonical());
                    if (!event.policyEvaluationId().equals(identity)) {
                        throw new IOException("Pending policy-denial identity is mismatched");
                    }
                }
                pending = new Slot(slotOffset, identity, allocation);
                break;
            } else {
                throw new IOException("Policy-denial commit marker is invalid");
            }
        }
        if (pending == null && size != slotOffset) {
            throw new IOException("Policy-denial outbox has trailing bytes");
        }
        return new ParsedOutbox(List.copyOf(committed), pending, slotOffset);
    }

    private Slot allocateSlot(
            FileChannel channel,
            long slotOffset,
            PolicyEvaluationId policyEvaluationId) throws IOException {
        if (slotOffset + SLOT_BYTES > MAX_OUTBOX_BYTES) {
            throw new PolicyDenialAuditCommitFailureException();
        }
        byte[] allocation = encodeAllocation(policyEvaluationId);
        channel.position(slotOffset);
        durability.writeAllocation(channel, ByteBuffer.wrap(allocation));
        durability.forceAllocation(channel);
        return new Slot(slotOffset, policyEvaluationId, allocation);
    }

    private void writeAndForceEvent(FileChannel channel, long offset, byte[] canonical)
            throws IOException {
        byte[] segment = encodeSegment(canonical);
        channel.position(offset);
        durability.writeEvent(channel, ByteBuffer.wrap(segment));
        durability.forceEvent(channel);
    }

    private static byte[] encodeAllocation(PolicyEvaluationId identity) {
        byte[] token = identity.token().getBytes(StandardCharsets.US_ASCII);
        ByteBuffer allocation = ByteBuffer.allocate(ALLOCATION_BYTES);
        allocation.putInt(ALLOCATION_MAGIC)
                .putShort(ALLOCATION_VERSION)
                .putShort((short) ALLOCATION_BYTES)
                .putShort((short) token.length)
                .put(token);
        allocation.position(ALLOCATION_BYTES - CHECKSUM_BYTES);
        allocation.put(boundHash(
                ALLOCATION_DOMAIN,
                Arrays.copyOf(allocation.array(), ALLOCATION_BYTES - CHECKSUM_BYTES)));
        return allocation.array();
    }

    private static PolicyEvaluationId decodeAllocation(byte[] allocation) throws IOException {
        if (allocation.length != ALLOCATION_BYTES
                || !MessageDigest.isEqual(
                        Arrays.copyOfRange(
                                allocation, ALLOCATION_BYTES - CHECKSUM_BYTES, ALLOCATION_BYTES),
                        boundHash(
                                ALLOCATION_DOMAIN,
                                Arrays.copyOf(allocation, ALLOCATION_BYTES - CHECKSUM_BYTES)))) {
            throw new IOException("Policy-denial allocation checksum is invalid");
        }
        ByteBuffer input = ByteBuffer.wrap(allocation);
        if (input.getInt() != ALLOCATION_MAGIC
                || input.getShort() != ALLOCATION_VERSION
                || input.getShort() != ALLOCATION_BYTES
                || input.getShort() != POLICY_EVALUATION_ID_BYTES) {
            throw new IOException("Unsupported policy-denial allocation");
        }
        byte[] token = new byte[POLICY_EVALUATION_ID_BYTES];
        input.get(token);
        requireZeroes(allocation, input.position(), ALLOCATION_BYTES - CHECKSUM_BYTES);
        try {
            return new PolicyEvaluationId(new String(token, StandardCharsets.US_ASCII));
        } catch (IllegalArgumentException failure) {
            throw new IOException("Policy-denial allocation identity is invalid", failure);
        }
    }

    private static byte[] encodeSegment(byte[] canonical) throws IOException {
        if (canonical.length == 0 || canonical.length > MAX_CANONICAL_BYTES) {
            throw new IOException("Canonical policy-denial event is outside bounds");
        }
        int encodedLength = Integer.BYTES + canonical.length + CHECKSUM_BYTES;
        if (encodedLength > SEGMENT_BYTES) {
            throw new IOException("Canonical policy-denial event exceeds its immutable segment");
        }
        ByteBuffer segment = ByteBuffer.allocate(SEGMENT_BYTES);
        segment.putInt(canonical.length)
                .put(canonical)
                .put(boundHash(SEGMENT_DOMAIN, canonical));
        return segment.array();
    }

    private static SegmentProbe probeSegment(FileChannel channel, long offset) throws IOException {
        long available = channel.size() - offset;
        if (available <= 0L) {
            return SegmentProbe.empty();
        }
        int readable = (int) Math.min(available, SEGMENT_BYTES);
        byte[] segment = readExact(channel, offset, readable).array();
        if (allZero(segment)) {
            return SegmentProbe.empty();
        }
        if (readable < Integer.BYTES) {
            return SegmentProbe.invalid();
        }
        int canonicalLength = ByteBuffer.wrap(segment).getInt();
        int encodedLength = Integer.BYTES + canonicalLength + CHECKSUM_BYTES;
        if (canonicalLength <= 0
                || canonicalLength > MAX_CANONICAL_BYTES
                || encodedLength > SEGMENT_BYTES
                || readable < encodedLength) {
            return SegmentProbe.invalid();
        }
        byte[] canonical = Arrays.copyOfRange(
                segment, Integer.BYTES, Integer.BYTES + canonicalLength);
        byte[] storedChecksum = Arrays.copyOfRange(
                segment, Integer.BYTES + canonicalLength, encodedLength);
        if (!MessageDigest.isEqual(storedChecksum, boundHash(SEGMENT_DOMAIN, canonical))
                || !allZero(segment, encodedLength, readable)) {
            return SegmentProbe.invalid();
        }
        return SegmentProbe.complete(canonical);
    }

    private static byte[] encodeCommitMarker(byte[] allocation, byte[] canonical) {
        ByteBuffer marker = ByteBuffer.allocate(COMMIT_MARKER_BYTES);
        marker.putInt(COMMIT_MAGIC)
                .putShort(COMMIT_VERSION)
                .putShort((short) COMMIT_MARKER_BYTES)
                .put(boundHash(ALLOCATION_DOMAIN, allocation))
                .put(boundHash(SEGMENT_DOMAIN, canonical));
        marker.position(COMMIT_MARKER_BYTES - CHECKSUM_BYTES);
        marker.put(boundHash(
                COMMIT_DOMAIN,
                Arrays.copyOf(marker.array(), COMMIT_MARKER_BYTES - CHECKSUM_BYTES)));
        return marker.array();
    }

    private static MarkerProbe probeMarker(FileChannel channel, long offset) throws IOException {
        long available = channel.size() - offset;
        if (available <= 0L) {
            return MarkerProbe.empty();
        }
        int readable = (int) Math.min(available, COMMIT_MARKER_BYTES);
        byte[] bytes = readExact(channel, offset, readable).array();
        if (allZero(bytes)) {
            return MarkerProbe.empty();
        }
        if (readable != COMMIT_MARKER_BYTES) {
            return MarkerProbe.invalid();
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(bytes);
            if (input.getInt() != COMMIT_MAGIC
                    || input.getShort() != COMMIT_VERSION
                    || input.getShort() != COMMIT_MARKER_BYTES) {
                return MarkerProbe.invalid();
            }
            byte[] allocationBinding = new byte[CHECKSUM_BYTES];
            input.get(allocationBinding);
            byte[] segmentBinding = new byte[CHECKSUM_BYTES];
            input.get(segmentBinding);
            requireZeroes(bytes, input.position(), COMMIT_MARKER_BYTES - CHECKSUM_BYTES);
            byte[] storedChecksum = Arrays.copyOfRange(
                    bytes, COMMIT_MARKER_BYTES - CHECKSUM_BYTES, COMMIT_MARKER_BYTES);
            if (!MessageDigest.isEqual(
                    storedChecksum,
                    boundHash(
                            COMMIT_DOMAIN,
                            Arrays.copyOf(bytes, COMMIT_MARKER_BYTES - CHECKSUM_BYTES)))) {
                return MarkerProbe.invalid();
            }
            return MarkerProbe.valid(allocationBinding, segmentBinding);
        } catch (RuntimeException failure) {
            return MarkerProbe.invalid();
        }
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
        var posix = Files.readAttributes(
                directory,
                java.nio.file.attribute.PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        if (!posix.permissions().equals(DIRECTORY_PERMISSIONS)
                || !posix.owner().equals(processOwner)) {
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
                durability.writeAllocation(channel, header);
                durability.forceAllocation(channel);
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
            throw new IOException("Policy-denial outbox identity changed");
        }
        return channel;
    }

    private void verifyOutboxBoundary() throws IOException {
        BasicFileAttributes attributes = readAttributes(outbox);
        var posix = Files.readAttributes(
                outbox,
                java.nio.file.attribute.PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        Object linkCount = Files.getAttribute(outbox, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()
                || attributes.isSymbolicLink()
                || !posix.permissions().equals(FILE_PERMISSIONS)
                || !posix.owner().equals(processOwner)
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
        } catch (IOException failure) {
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

    private static void writeUtf8(DataOutputStream output, String value, int maximum)
            throws IOException {
        byte[] encoded = Objects.requireNonNull(value, "value").getBytes(StandardCharsets.UTF_8);
        if (encoded.length > maximum) {
            throw new IOException("Canonical policy-denial field exceeds its bound");
        }
        output.writeShort(encoded.length);
        output.write(encoded);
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

    private record CommittedEvent(PolicyDenialEvent event, byte[] canonical) {
    }

    private record ParsedOutbox(
            List<CommittedEvent> events,
            Slot pendingSlot,
            long nextSlotOffset) {
    }

    private record Slot(
            long offset,
            PolicyEvaluationId policyEvaluationId,
            byte[] allocation) {
    }

    private enum SegmentState {
        EMPTY,
        COMPLETE,
        INVALID
    }

    private record SegmentProbe(SegmentState state, byte[] canonical) {
        private static SegmentProbe empty() {
            return new SegmentProbe(SegmentState.EMPTY, null);
        }

        private static SegmentProbe complete(byte[] canonical) {
            return new SegmentProbe(SegmentState.COMPLETE, canonical);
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
            byte[] allocationBinding,
            byte[] segmentBinding) {
        private static MarkerProbe empty() {
            return new MarkerProbe(MarkerState.EMPTY, null, null);
        }

        private static MarkerProbe valid(byte[] allocationBinding, byte[] segmentBinding) {
            return new MarkerProbe(MarkerState.VALID, allocationBinding, segmentBinding);
        }

        private static MarkerProbe invalid() {
            return new MarkerProbe(MarkerState.INVALID, null, null);
        }
    }
}
