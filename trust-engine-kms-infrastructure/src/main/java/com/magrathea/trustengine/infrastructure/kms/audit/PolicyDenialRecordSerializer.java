package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.InvalidPolicyDenialEventException;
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
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Serialization and deserialization of policy-denial audit outbox records.
 * <p>
 * Handles canonical event encoding, allocation frames, event frames, and commit markers.
 */
final class PolicyDenialRecordSerializer {
    static final int MAGIC = 0x4d504441; // MPDA
    static final int ALLOCATION_MAGIC = 0x50414c43; // PALC
    static final int EVENT_MAGIC = 0x50455654; // PEVT
    static final int COMMIT_MAGIC = 0x50434d54; // PCMT
    static final short FORMAT_VERSION = 2;
    static final short HEADER_BYTES = 8;
    static final short FRAME_VERSION = 2;
    static final int CHECKSUM_BYTES = 32;
    static final int ALLOCATION_BYTES = 128;
    static final int EVENT_BYTES = 4096;
    static final int COMMIT_MARKER_BYTES = 128;
    static final int PRIMARY_EVENT_OFFSET = ALLOCATION_BYTES;
    static final int PRIMARY_MARKER_OFFSET = PRIMARY_EVENT_OFFSET + EVENT_BYTES;
    static final int RECOVERY_EVENT_OFFSET = PRIMARY_MARKER_OFFSET + COMMIT_MARKER_BYTES;
    static final int RECOVERY_MARKER_OFFSET = RECOVERY_EVENT_OFFSET + EVENT_BYTES;
    static final int PRIMARY_ORDINAL = 0;
    static final int RECOVERY_ORDINAL = 1;
    static final int POLICY_EVALUATION_ID_BYTES = 22;
    static final int MAX_FIELD_NAME_BYTES = 32;
    static final int MAX_FIELD_VALUE_BYTES = 2048;
    static final int MAX_CALLER_IDENTITY_BYTES = 512;
    static final int MAX_CANONICAL_BYTES = 4000;
    static final int EXTENT_BYTES = 8576;
    static final byte[] CANONICAL_DOMAIN =
            "MAG_POLICY_DENIAL_CANONICAL_EVENT_V2".getBytes(StandardCharsets.US_ASCII);
    static final byte[] ALLOCATION_FRAME_DOMAIN =
            "MAG_POLICY_DENIAL_ALLOCATION_FRAME_V2".getBytes(StandardCharsets.US_ASCII);
    static final byte[] ALLOCATION_BINDING_DOMAIN =
            "MAG_POLICY_DENIAL_ALLOCATION_BINDING_V2".getBytes(StandardCharsets.US_ASCII);
    static final byte[] EVENT_FRAME_DOMAIN =
            "MAG_POLICY_DENIAL_EVENT_FRAME_V2".getBytes(StandardCharsets.US_ASCII);
    static final byte[] EVENT_FRAME_BINDING_DOMAIN =
            "MAG_POLICY_DENIAL_EVENT_FRAME_BINDING_V2".getBytes(StandardCharsets.US_ASCII);
    static final byte[] MARKER_FRAME_DOMAIN =
            "MAG_POLICY_DENIAL_MARKER_FRAME_V2".getBytes(StandardCharsets.US_ASCII);
    static final List<String> CANONICAL_FIELD_NAMES = List.of(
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
    private static final int CALLER_IDENTITY_FIELD_INDEX =
            CANONICAL_FIELD_NAMES.indexOf("callerIdentity");

    /**
     * Encodes a {@link PolicyDenialEvent} into its canonical byte representation.
     */
    byte[] encodeCanonical(PolicyDenialEvent event) throws IOException {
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
                int maximumValueBytes = index == CALLER_IDENTITY_FIELD_INDEX
                        ? MAX_CALLER_IDENTITY_BYTES
                        : MAX_FIELD_VALUE_BYTES;
                try {
                    writeUtf8(output, values.get(index), maximumValueBytes);
                } catch (IOException invalidCallerIdentity) {
                    if (index == CALLER_IDENTITY_FIELD_INDEX) {
                        throw InvalidPolicyDenialEventException.invalidCallerIdentity();
                    }
                    throw invalidCallerIdentity;
                }
            }
        }
        byte[] canonical = bytes.toByteArray();
        if (canonical.length > MAX_CANONICAL_BYTES) {
            throw new IOException("Canonical policy-denial event exceeds its bound");
        }
        return canonical;
    }

    /**
     * Decodes a canonical byte representation back into a {@link PolicyDenialEvent}.
     */
    PolicyDenialEvent decodeCanonical(byte[] canonical) throws IOException {
        try (DataInputStream input = new DataInputStream(
                new ByteArrayInputStream(canonical))) {
            if (input.readUnsignedShort() != CANONICAL_FIELD_NAMES.size()) {
                throw new IOException("Canonical policy-denial field count is invalid");
            }
            List<String> values = new ArrayList<>(CANONICAL_FIELD_NAMES.size());
            for (int index = 0; index < CANONICAL_FIELD_NAMES.size(); index++) {
                String expectedName = CANONICAL_FIELD_NAMES.get(index);
                String name = readUtf8(input, MAX_FIELD_NAME_BYTES);
                if (!name.equals(expectedName)) {
                    throw new IOException(
                            "Canonical policy-denial field order is invalid");
                }
                int maximumValueBytes = index == CALLER_IDENTITY_FIELD_INDEX
                        ? MAX_CALLER_IDENTITY_BYTES
                        : MAX_FIELD_VALUE_BYTES;
                values.add(readUtf8(input, maximumValueBytes));
            }
            if (input.available() != 0
                    || !values.get(0).equals(
                            PolicyAuditEventType.POLICY_DENIED_OPERATION.name())
                    || !values.get(9).equals(
                            PolicyDenialOutcome.DENIED.name())) {
                throw new IOException(
                        "Canonical policy-denial event has unsupported fields");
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
                throw new IOException(
                        "Policy-denial event is not canonically encoded");
            }
            return event;
        } catch (EOFException
                | DateTimeParseException
                | IllegalArgumentException failure) {
            throw new IOException(
                    "Canonical policy-denial event is invalid", failure);
        }
    }

    /**
     * Encodes an allocation frame for a given ordinal and identity.
     */
    byte[] encodeAllocation(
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
                Arrays.copyOf(allocation.array(),
                        ALLOCATION_BYTES - CHECKSUM_BYTES)));
        return allocation.array();
    }

    /**
     * Decodes an allocation frame at the given offset.
     */
    PolicyDenialSegmentManager.Allocation decodeAllocation(
            long offset,
            int expectedOrdinal,
            byte[] allocation) throws IOException {
        if (allocation.length != ALLOCATION_BYTES
                || !MessageDigest.isEqual(
                        Arrays.copyOfRange(allocation,
                                ALLOCATION_BYTES - CHECKSUM_BYTES, ALLOCATION_BYTES),
                        boundHash(ALLOCATION_FRAME_DOMAIN,
                                Arrays.copyOf(allocation,
                                        ALLOCATION_BYTES - CHECKSUM_BYTES)))) {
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
        requireZeroes(allocation, input.position(),
                ALLOCATION_BYTES - CHECKSUM_BYTES);
        try {
            PolicyEvaluationId identity = new PolicyEvaluationId(
                    new String(token, StandardCharsets.US_ASCII));
            return new PolicyDenialSegmentManager.Allocation(
                    offset, expectedOrdinal, identity, canonicalHash, allocation);
        } catch (IllegalArgumentException failure) {
            throw new IOException(
                    "Policy-denial allocation identity is invalid", failure);
        }
    }

    /**
     * Encodes an event frame containing the canonical event bytes.
     */
    byte[] encodeEventFrame(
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
        frame.put(boundHash(EVENT_FRAME_DOMAIN,
                Arrays.copyOf(frame.array(), checksumOffset)));
        return frame.array();
    }

    /**
     * Probes an event frame at the given offset and returns its parsed state.
     */
    PolicyDenialSegmentManager.EventFrame probeEventFrame(
            FileChannel channel,
            long offset,
            int expectedOrdinal) throws IOException {
        byte[] bytes = readAvailable(channel, offset, EVENT_BYTES);
        if (bytes.length == 0 || allZero(bytes)) {
            return PolicyDenialSegmentManager.EventFrame.empty();
        }
        if (bytes.length < 16) {
            return PolicyDenialSegmentManager.EventFrame.torn(bytes);
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(bytes);
            if (input.getInt() != EVENT_MAGIC
                    || input.getShort() != FRAME_VERSION
                    || input.getShort() != EVENT_BYTES
                    || input.getInt() != expectedOrdinal) {
                return PolicyDenialSegmentManager.EventFrame.corrupt(bytes);
            }
            int canonicalLength = input.getInt();
            if (canonicalLength <= 0 || canonicalLength > MAX_CANONICAL_BYTES) {
                return PolicyDenialSegmentManager.EventFrame.corrupt(bytes);
            }
            long checksumOffsetCandidate = 16L + CHECKSUM_BYTES + canonicalLength;
            long encodedLengthCandidate = checksumOffsetCandidate + CHECKSUM_BYTES;
            if (encodedLengthCandidate > EVENT_BYTES) {
                return PolicyDenialSegmentManager.EventFrame.corrupt(bytes);
            }
            int checksumOffset = Math.toIntExact(checksumOffsetCandidate);
            int encodedLength = Math.toIntExact(encodedLengthCandidate);
            if (bytes.length < encodedLength) {
                return PolicyDenialSegmentManager.EventFrame.torn(bytes);
            }
            byte[] canonicalHash = new byte[CHECKSUM_BYTES];
            input.get(canonicalHash);
            byte[] canonical = new byte[canonicalLength];
            input.get(canonical);
            byte[] storedChecksum = Arrays.copyOfRange(
                    bytes, checksumOffset, encodedLength);
            if (!allZero(bytes, encodedLength, bytes.length)) {
                return PolicyDenialSegmentManager.EventFrame.corrupt(bytes);
            }
            byte[] expectedChecksum = boundHash(
                    EVENT_FRAME_DOMAIN,
                    Arrays.copyOf(bytes, checksumOffset));
            if (!MessageDigest.isEqual(storedChecksum, expectedChecksum)) {
                return allZero(storedChecksum)
                        ? PolicyDenialSegmentManager.EventFrame.torn(bytes)
                        : PolicyDenialSegmentManager.EventFrame.corrupt(bytes);
            }
            if (bytes.length != EVENT_BYTES) {
                return PolicyDenialSegmentManager.EventFrame.torn(bytes);
            }
            return PolicyDenialSegmentManager.EventFrame.complete(
                    expectedOrdinal, canonicalHash, canonical, bytes);
        } catch (RuntimeException failure) {
            return PolicyDenialSegmentManager.EventFrame.corrupt(bytes);
        }
    }

    /**
     * Encodes a commit marker frame.
     */
    byte[] encodeCommitMarker(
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
        marker.put(boundHash(MARKER_FRAME_DOMAIN,
                Arrays.copyOf(marker.array(),
                        COMMIT_MARKER_BYTES - CHECKSUM_BYTES)));
        return marker.array();
    }

    /**
     * Probes a marker frame at the given offset and returns its parsed state.
     */
    PolicyDenialSegmentManager.MarkerFrame probeMarkerFrame(
            FileChannel channel,
            long offset,
            int expectedOrdinal) throws IOException {
        byte[] bytes = readAvailable(channel, offset, COMMIT_MARKER_BYTES);
        if (bytes.length == 0 || allZero(bytes)) {
            return PolicyDenialSegmentManager.MarkerFrame.empty();
        }
        if (bytes.length < 16) {
            return PolicyDenialSegmentManager.MarkerFrame.torn(bytes);
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(bytes);
            if (input.getInt() != COMMIT_MAGIC
                    || input.getShort() != FRAME_VERSION
                    || input.getShort() != COMMIT_MARKER_BYTES
                    || input.getInt() != expectedOrdinal) {
                return PolicyDenialSegmentManager.MarkerFrame.corrupt(bytes);
            }
            int selectedOrdinal = input.getInt();
            if (bytes.length < COMMIT_MARKER_BYTES) {
                return PolicyDenialSegmentManager.MarkerFrame.torn(bytes);
            }
            byte[] allocationBinding = new byte[CHECKSUM_BYTES];
            input.get(allocationBinding);
            byte[] eventFrameBinding = new byte[CHECKSUM_BYTES];
            input.get(eventFrameBinding);
            if (bytes.length != COMMIT_MARKER_BYTES
                    || !allZero(bytes, input.position(),
                            COMMIT_MARKER_BYTES - CHECKSUM_BYTES)) {
                return PolicyDenialSegmentManager.MarkerFrame.corrupt(bytes);
            }
            byte[] storedChecksum = Arrays.copyOfRange(
                    bytes,
                    COMMIT_MARKER_BYTES - CHECKSUM_BYTES,
                    COMMIT_MARKER_BYTES);
            byte[] expectedChecksum = boundHash(
                    MARKER_FRAME_DOMAIN,
                    Arrays.copyOf(bytes,
                            COMMIT_MARKER_BYTES - CHECKSUM_BYTES));
            if (!MessageDigest.isEqual(storedChecksum, expectedChecksum)) {
                return allZero(storedChecksum)
                        ? PolicyDenialSegmentManager.MarkerFrame.torn(bytes)
                        : PolicyDenialSegmentManager.MarkerFrame.corrupt(bytes);
            }
            return PolicyDenialSegmentManager.MarkerFrame.complete(
                    expectedOrdinal,
                    selectedOrdinal,
                    allocationBinding,
                    eventFrameBinding,
                    bytes);
        } catch (RuntimeException failure) {
            return PolicyDenialSegmentManager.MarkerFrame.corrupt(bytes);
        }
    }

    // --- Wire helpers ---

    byte[] boundHash(byte[] domain, byte[] value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain);
            digest.update(ByteBuffer.allocate(Integer.BYTES)
                    .putInt(value.length).array());
            digest.update(value);
            return digest.digest();
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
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
                throw new IOException(
                        "Canonical policy-denial field exceeds its bound");
            }
            output.writeShort(encoded.length);
            output.write(encoded);
        } catch (CharacterCodingException failure) {
            throw new IOException(
                    "Canonical policy-denial field is not strict UTF-8", failure);
        }
    }

    private static String readUtf8(DataInputStream input, int maximum) throws IOException {
        int length = input.readUnsignedShort();
        if (length > maximum) {
            throw new IOException(
                    "Canonical policy-denial field exceeds its bound");
        }
        byte[] encoded = input.readNBytes(length);
        if (encoded.length != length) {
            throw new EOFException(
                    "Canonical policy-denial field is truncated");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded))
                    .toString();
        } catch (CharacterCodingException failure) {
            throw new IOException(
                    "Canonical policy-denial field is not UTF-8", failure);
        }
    }

    static void requireZeroes(byte[] value, int start, int end) throws IOException {
        if (!allZero(value, start, end)) {
            throw new IOException("Policy-denial reserved bytes are not zero");
        }
    }

    static boolean allZero(byte[] value) {
        return allZero(value, 0, value.length);
    }

    static boolean allZero(byte[] value, int start, int end) {
        for (int index = start; index < end; index++) {
            if (value[index] != 0) {
                return false;
            }
        }
        return true;
    }

    static byte[] readAvailable(FileChannel channel, long offset, int maximum)
            throws IOException {
        long available = channel.size() - offset;
        if (available <= 0L) {
            return new byte[0];
        }
        return readExact(channel, offset,
                (int) Math.min(available, maximum)).array();
    }

    static ByteBuffer readExact(FileChannel channel, long offset, int length)
            throws IOException {
        ByteBuffer target = ByteBuffer.allocate(length);
        channel.position(offset);
        while (target.hasRemaining()) {
            if (channel.read(target) < 0) {
                throw new EOFException(
                        "Policy-denial outbox ended unexpectedly");
            }
        }
        return target.flip();
    }
}
