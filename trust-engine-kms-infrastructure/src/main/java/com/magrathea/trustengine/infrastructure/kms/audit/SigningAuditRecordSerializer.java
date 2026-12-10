package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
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
import com.magrathea.trustengine.infrastructure.kms.signing.FixedWidthSigningRequestFingerprintCodecAdapter;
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
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Serialization and deserialization of signing audit outbox records.
 * <p>
 * Handles frame encoding/decoding, allocation encoding/decoding, commit marker encoding,
 * segment probing, and commitment computation.
 */
final class SigningAuditRecordSerializer {
    // @TODO: replace with proper BINARY parser/encoder
    static final int MAGIC = 0x4d534953; // MSIS
    static final int ALLOCATION_MAGIC = 0x414c4f43; // ALOC
    static final int COMMIT_MAGIC = 0x434d4954; // CMIT
    static final short FORMAT_VERSION = 1;
    static final short HEADER_BYTES = 8;
    static final short FRAME_VERSION = 2;
    static final short ALLOCATION_VERSION = 1;
    static final short COMMIT_VERSION = 1;
    static final short INTENT_FRAME = 1;
    static final short SUCCESS_FRAME = 2;
    static final short FAILURE_FRAME = 3;
    static final short UNCERTAIN_FRAME = 4;
    static final int CHECKSUM_BYTES = 32;
    static final int FINGERPRINT_BYTES = 32;
    private static final FixedWidthSigningRequestFingerprintCodecAdapter FINGERPRINT_CODEC =
            new FixedWidthSigningRequestFingerprintCodecAdapter();
    private static final SigningTerminalOutcomeTokenCodec OUTCOME_CODEC =
            new SigningTerminalOutcomeTokenCodec();
    static final int COMMITMENT_BYTES = 64;
    static final int MAX_OPERATION_ID_BYTES = 64;
    static final int MAX_CALLER_BYTES = 512;
    static final int MAX_HANDLE_BYTES = 255;
    static final int MAX_TOKEN_BYTES = 64;
    static final int ALLOCATION_BYTES = 192;
    static final int SEGMENT_BYTES = 4096;
    static final int COMMIT_MARKER_BYTES = 128;
    static final byte[] COMMITMENT_DOMAIN =
            asciiConstant("MAG_SIGNING_AUDIT_FRAME_COMMITMENT_V1");
    static final byte[] ALLOCATION_BINDING_DOMAIN =
            asciiConstant("MAG_SIGNING_AUDIT_ALLOCATION_BINDING_V1");
    static final byte[] FRAME_BINDING_DOMAIN =
            asciiConstant("MAG_SIGNING_AUDIT_SEGMENT_BINDING_V1");
    static final byte[] COMMIT_BINDING_DOMAIN =
            asciiConstant("MAG_SIGNING_AUDIT_COMMIT_BINDING_V1");
    static final short PRIMARY_COPY = 1;
    static final short RECOVERY_COPY = 2;
    static final int MAX_FRAME_BYTES = 4096;

    /**
     * Encodes a signing audit event into a checksummed frame.
     */
    byte[] encodeFrame(SigningAuditEvent event) throws IOException {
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
            writeBounded(body, ascii(
                    event.eventId().operationId().token(), MAX_OPERATION_ID_BYTES));
            writeBounded(body, ascii(
                    event.eventId().phase().wireToken(), MAX_TOKEN_BYTES));
            writeBounded(body, utf8(event.callerIdentity(), MAX_CALLER_BYTES));
            writeBounded(body, utf8(event.keyHandle().token(), MAX_HANDLE_BYTES));
            writeBounded(body, ascii(
                    event.operationKind().wireToken(), MAX_TOKEN_BYTES));
            writeBounded(body, ascii(
                    event.signingScheme().wireToken(), MAX_TOKEN_BYTES));
            writeBounded(body, FINGERPRINT_CODEC.encode(event.requestFingerprint()));
            switch (event) {
                case SigningIntentAuditEvent intent ->
                    writeBounded(body, ascii(
                            intent.reservationCommitment(), COMMITMENT_BYTES));
                case SigningSuccessAuditEvent success -> {
                    writeBounded(body, ascii(
                            OUTCOME_CODEC.encode(success.outcome()), MAX_TOKEN_BYTES));
                    writeBounded(body, ascii(
                            success.terminalResultCommitment(), COMMITMENT_BYTES));
                }
                case SigningFailureAuditEvent failure -> {
                    writeBounded(body, ascii(
                            OUTCOME_CODEC.encode(failure.outcome()), MAX_TOKEN_BYTES));
                    writeBounded(body, ascii(
                            failure.terminalResultCommitment(), COMMITMENT_BYTES));
                }
                case SigningUncertainAuditEvent uncertain -> {
                    writeBounded(body, ascii(
                            OUTCOME_CODEC.encode(uncertain.outcome()), MAX_TOKEN_BYTES));
                    writeBounded(body, ascii(
                            uncertain.terminalResultCommitment(), COMMITMENT_BYTES));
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

    /**
     * Decodes a signing audit frame back into an event.
     */
    SigningAuditEvent decodeFrame(byte[] frame) throws IOException {
        int checksumOffset = frame.length - CHECKSUM_BYTES;
        if (!MessageDigest.isEqual(
                sha256(Arrays.copyOf(frame, checksumOffset)),
                Arrays.copyOfRange(frame, checksumOffset, frame.length))) {
            throw new IOException("Signing audit frame checksum mismatch");
        }
        try (DataInputStream input = new DataInputStream(
                new ByteArrayInputStream(
                        frame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            if (input.readShort() != FRAME_VERSION) {
                throw new IOException("Unsupported signing audit frame version");
            }
            short frameType = input.readShort();
            SigningOperationId operationId = new SigningOperationId(
                    readAscii(input, MAX_OPERATION_ID_BYTES, "operation identity"));
            SigningAuditEventPhase phase = SigningAuditEventPhase.findByWireToken(
                            readAscii(input, MAX_TOKEN_BYTES, "event phase"))
                    .orElseThrow(() -> new IOException(
                            "Unsupported signing audit phase"));
            SigningAuditEventId eventId = new SigningAuditEventId(
                    operationId, phase);
            String caller = readUtf8(
                    input, MAX_CALLER_BYTES, "caller identity");
            KeyHandle keyHandle = new KeyHandle(
                    readUtf8(input, MAX_HANDLE_BYTES, "key handle"));
            SigningOperationKind operationKind = SigningOperationKind.findByWireToken(
                            readAscii(input, MAX_TOKEN_BYTES, "operation kind"))
                    .orElseThrow(() -> new IOException(
                            "Unsupported signing operation kind"));
            SigningScheme scheme = SigningScheme.findByWireToken(
                            readAscii(input, MAX_TOKEN_BYTES, "signing scheme"))
                    .orElseThrow(() -> new IOException(
                            "Unsupported signing scheme"));
            SigningRequestFingerprint fingerprint = FINGERPRINT_CODEC.decode(
                    readBounded(input, FINGERPRINT_BYTES, "request fingerprint"));
            if (frameType == INTENT_FRAME) {
                String reservationCommitment = readAscii(
                        input, COMMITMENT_BYTES, "reservation commitment");
                Instant initialRequestTime = readInstant(input);
                Instant occurredAt = readInstant(input);
                if (!initialRequestTime.equals(occurredAt)) {
                    throw new IOException(
                            "Signing intent time differs from its initial request time");
                }
                if (input.available() != 0) {
                    throw new IOException(
                            "Signing audit frame has trailing payload");
                }
                return new SigningIntentAuditEvent(
                        eventId, caller, keyHandle, operationKind, scheme,
                        fingerprint, initialRequestTime, reservationCommitment);
            }
            if (frameType != SUCCESS_FRAME
                    && frameType != FAILURE_FRAME
                    && frameType != UNCERTAIN_FRAME) {
                throw new IOException("Unsupported signing audit frame type");
            }
            SigningTerminalOutcome outcome = OUTCOME_CODEC.decode(
                            readAscii(input, MAX_TOKEN_BYTES, "terminal outcome"))
                    .orElseThrow(() -> new IOException(
                            "Unsupported signing terminal outcome"));
            String resultCommitment = readAscii(
                    input, COMMITMENT_BYTES, "terminal result commitment");
            Instant initialRequestTime = readInstant(input);
            Instant occurredAt = readInstant(input);
            if (input.available() != 0) {
                throw new IOException(
                        "Signing audit frame has trailing payload");
            }
            return switch (frameType) {
                case SUCCESS_FRAME -> new SigningSuccessAuditEvent(
                        eventId, caller, keyHandle, operationKind, scheme,
                        fingerprint, initialRequestTime, occurredAt,
                        outcome, resultCommitment);
                case FAILURE_FRAME -> new SigningFailureAuditEvent(
                        eventId, caller, keyHandle, operationKind, scheme,
                        fingerprint, initialRequestTime, occurredAt,
                        outcome, resultCommitment);
                case UNCERTAIN_FRAME -> new SigningUncertainAuditEvent(
                        eventId, caller, keyHandle, operationKind, scheme,
                        fingerprint, initialRequestTime, occurredAt,
                        outcome, resultCommitment);
                default -> throw new IOException(
                        "Unsupported signing audit frame type");
            };
        } catch (EOFException | IllegalArgumentException failure) {
            throw new IOException(
                    "Signing audit frame contains invalid data", failure);
        }
    }

    /**
     * Encodes an allocation for a given event ID.
     */
    byte[] encodeAllocation(SigningAuditEventId eventId) throws IOException {
        byte[] operationId = ascii(
                eventId.operationId().token(), MAX_OPERATION_ID_BYTES);
        byte[] phase = ascii(
                eventId.phase().wireToken(), MAX_TOKEN_BYTES);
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
                Arrays.copyOf(allocation.array(),
                        ALLOCATION_BYTES - CHECKSUM_BYTES)));
        return allocation.array();
    }

    /**
     * Decodes an allocation into an event ID.
     */
    SigningAuditEventId decodeAllocation(byte[] allocation) throws IOException {
        if (allocation.length != ALLOCATION_BYTES
                || !MessageDigest.isEqual(
                        Arrays.copyOfRange(allocation,
                                ALLOCATION_BYTES - CHECKSUM_BYTES, ALLOCATION_BYTES),
                        boundHash(ALLOCATION_BINDING_DOMAIN,
                                Arrays.copyOf(allocation,
                                        ALLOCATION_BYTES - CHECKSUM_BYTES)))) {
            throw new IOException(
                    "Signing audit allocation binding is invalid");
        }
        ByteBuffer input = ByteBuffer.wrap(allocation);
        if (input.getInt() != ALLOCATION_MAGIC
                || input.getShort() != ALLOCATION_VERSION
                || input.getShort() != ALLOCATION_BYTES) {
            throw new IOException("Unsupported signing audit allocation");
        }
        int operationLength = Short.toUnsignedInt(input.getShort());
        if (operationLength == 0 || operationLength > MAX_OPERATION_ID_BYTES) {
            throw new IOException(
                    "Signing audit allocation operation identity is outside bounds");
        }
        byte[] operation = new byte[operationLength];
        input.get(operation);
        int phaseLength = Short.toUnsignedInt(input.getShort());
        if (phaseLength == 0 || phaseLength > MAX_TOKEN_BYTES) {
            throw new IOException(
                    "Signing audit allocation phase is outside bounds");
        }
        byte[] phase = new byte[phaseLength];
        input.get(phase);
        requireZeroes(allocation, input.position(),
                ALLOCATION_BYTES - CHECKSUM_BYTES);
        try {
            SigningOperationId operationId = new SigningOperationId(
                    new String(operation, StandardCharsets.US_ASCII));
            SigningAuditEventPhase eventPhase = SigningAuditEventPhase
                    .findByWireToken(new String(phase, StandardCharsets.US_ASCII))
                    .orElseThrow(() -> new IOException(
                            "Unsupported signing audit allocation phase"));
            return new SigningAuditEventId(operationId, eventPhase);
        } catch (IllegalArgumentException failure) {
            throw new IOException(
                    "Signing audit allocation identity is invalid", failure);
        }
    }

    /**
     * Encodes a commit marker.
     */
    byte[] encodeCommitMarker(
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
        marker.put(boundHash(COMMIT_BINDING_DOMAIN,
                Arrays.copyOf(marker.array(),
                        COMMIT_MARKER_BYTES - CHECKSUM_BYTES)));
        return marker.array();
    }

    /**
     * Probes a segment at the given offset.
     */
    SigningAuditSegmentManager.SegmentProbe probeSegment(
            FileChannel channel,
            long segmentOffset) throws IOException {
        long available = channel.size() - segmentOffset;
        if (available <= 0L) {
            return SigningAuditSegmentManager.SegmentProbe.empty();
        }
        int readable = (int) Math.min(available, SEGMENT_BYTES);
        byte[] segment = readExact(channel, segmentOffset, readable).array();
        if (allZero(segment)) {
            return SigningAuditSegmentManager.SegmentProbe.empty();
        }
        if (readable < Integer.BYTES) {
            return SigningAuditSegmentManager.SegmentProbe.invalid();
        }
        int payloadLength = ByteBuffer.wrap(segment).getInt();
        int frameLength = Integer.BYTES + payloadLength;
        if (payloadLength < CHECKSUM_BYTES + 32
                || frameLength > MAX_FRAME_BYTES
                || readable < frameLength) {
            return SigningAuditSegmentManager.SegmentProbe.invalid();
        }
        try {
            requireZeroes(segment, frameLength, readable);
            byte[] frame = Arrays.copyOf(segment, frameLength);
            decodeFrame(frame);
            return SigningAuditSegmentManager.SegmentProbe.complete(frame);
        } catch (IOException | RuntimeException invalid) {
            return SigningAuditSegmentManager.SegmentProbe.invalid();
        }
    }

    /**
     * Probes a commit marker at the given offset.
     */
    SigningAuditSegmentManager.MarkerProbe probeMarker(
            FileChannel channel,
            long markerOffset,
            byte[] allocation) throws IOException {
        long available = channel.size() - markerOffset;
        if (available <= 0L) {
            return SigningAuditSegmentManager.MarkerProbe.empty();
        }
        int readable = (int) Math.min(available, COMMIT_MARKER_BYTES);
        byte[] readableMarker = readExact(channel, markerOffset, readable).array();
        if (allZero(readableMarker)) {
            return SigningAuditSegmentManager.MarkerProbe.empty();
        }
        byte[] marker = readable == COMMIT_MARKER_BYTES
                ? readableMarker
                : Arrays.copyOf(readableMarker, COMMIT_MARKER_BYTES);
        if (readable != COMMIT_MARKER_BYTES) {
            return SigningAuditSegmentManager.MarkerProbe.invalid(marker);
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(marker);
            if (input.getInt() != COMMIT_MAGIC
                    || input.getShort() != COMMIT_VERSION
                    || input.getShort() != COMMIT_MARKER_BYTES) {
                return SigningAuditSegmentManager.MarkerProbe.invalid(marker);
            }
            short copy = input.getShort();
            if ((copy != PRIMARY_COPY && copy != RECOVERY_COPY)
                    || input.getShort() != 0) {
                return SigningAuditSegmentManager.MarkerProbe.invalid(marker);
            }
            byte[] allocationBinding = new byte[CHECKSUM_BYTES];
            input.get(allocationBinding);
            byte[] frameBinding = new byte[CHECKSUM_BYTES];
            input.get(frameBinding);
            requireZeroes(marker, input.position(),
                    COMMIT_MARKER_BYTES - CHECKSUM_BYTES);
            byte[] expectedMarkerBinding = boundHash(COMMIT_BINDING_DOMAIN,
                    Arrays.copyOf(marker,
                            COMMIT_MARKER_BYTES - CHECKSUM_BYTES));
            byte[] storedMarkerBinding = Arrays.copyOfRange(marker,
                    COMMIT_MARKER_BYTES - CHECKSUM_BYTES, COMMIT_MARKER_BYTES);
            if (!MessageDigest.isEqual(allocationBinding,
                    boundHash(ALLOCATION_BINDING_DOMAIN, allocation))
                    || !MessageDigest.isEqual(
                            storedMarkerBinding, expectedMarkerBinding)) {
                return SigningAuditSegmentManager.MarkerProbe.invalid(marker);
            }
            return SigningAuditSegmentManager.MarkerProbe.valid(copy, frameBinding);
        } catch (IOException | RuntimeException invalid) {
            return SigningAuditSegmentManager.MarkerProbe.invalid(marker);
        }
    }

    String frameCommitment(byte[] frame) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(COMMITMENT_DOMAIN);
            digest.update(frame);
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(
                    "SHA-256 is unavailable", impossible);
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
            throw new IllegalStateException(
                    "SHA-256 is unavailable", impossible);
        }
    }

    byte[] sha256(byte[] value) throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IOException(
                    "SHA-256 is unavailable", impossible);
        }
    }

    static void requireZeroes(byte[] value, int start, int end) throws IOException {
        for (int index = start; index < end; index++) {
            if (value[index] != 0) {
                throw new IOException(
                        "Signing audit reserved capacity contains unexpected data");
            }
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

    static ByteBuffer readExact(FileChannel channel, long offset, int length)
            throws IOException {
        ByteBuffer target = ByteBuffer.allocate(length);
        channel.position(offset);
        while (target.hasRemaining()) {
            if (channel.read(target) < 0) {
                throw new EOFException(
                        "Signing audit storage ended unexpectedly");
            }
        }
        target.flip();
        return target;
    }

    private static byte[] utf8(String value, int maximum) throws IOException {
        byte[] encoded = encodeStrictText(value, StandardCharsets.UTF_8, "UTF-8");
        if (encoded.length == 0 || encoded.length > maximum) {
            throw new IOException(
                    "Signing audit UTF-8 field is outside bounds");
        }
        return encoded;
    }

    private static byte[] ascii(String value, int maximum) throws IOException {
        byte[] encoded = encodeStrictText(value, StandardCharsets.US_ASCII, "ASCII");
        if (encoded.length == 0 || encoded.length > maximum) {
            throw new IOException(
                    "Signing audit ASCII field is outside bounds");
        }
        return encoded;
    }

    private static byte[] asciiConstant(String value) {
        try {
            return ascii(value, value.length());
        } catch (IOException failure) {
            throw new ExceptionInInitializerError(failure);
        }
    }

    private static byte[] encodeStrictText(
            String value, java.nio.charset.Charset charset, String format)
            throws IOException {
        try {
            ByteBuffer encoded = charset.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(Objects.requireNonNull(value, "value")));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException failure) {
            throw new IOException("Signing audit " + format + " text is malformed", failure);
        }
    }

    private static void writeBounded(DataOutputStream output, byte[] value)
            throws IOException {
        if (value.length > Short.MAX_VALUE) {
            throw new IOException(
                    "Signing audit field exceeds encoding bound");
        }
        output.writeShort(value.length);
        output.write(value);
    }

    private static byte[] readBounded(
            DataInputStream input, int maximum, String role)
            throws IOException {
        int length = input.readUnsignedShort();
        if (length == 0 || length > maximum) {
            throw new IOException(
                    "Signing audit " + role + " is outside bounds");
        }
        byte[] value = input.readNBytes(length);
        if (value.length != length) {
            throw new EOFException(
                    "Signing audit " + role + " is truncated");
        }
        return value;
    }

    private static String readAscii(
            DataInputStream input, int maximum, String role)
            throws IOException {
        byte[] value = readBounded(input, maximum, role);
        for (byte octet : value) {
            if ((octet & 0x80) != 0) {
                throw new IOException(
                        "Signing audit " + role + " is not ASCII");
            }
        }
        return new String(value, StandardCharsets.US_ASCII);
    }

    private static String readUtf8(
            DataInputStream input, int maximum, String role)
            throws IOException {
        byte[] value = readBounded(input, maximum, role);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(value))
                    .toString();
        } catch (java.nio.charset.CharacterCodingException failure) {
            throw new IOException(
                    "Signing audit " + role + " is not UTF-8", failure);
        }
    }

    private static void writeInstant(DataOutputStream output, Instant value)
            throws IOException {
        output.writeLong(value.getEpochSecond());
        output.writeInt(value.getNano());
    }

    private static Instant readInstant(DataInputStream input) throws IOException {
        try {
            return Instant.ofEpochSecond(input.readLong(), input.readInt());
        } catch (java.time.DateTimeException failure) {
            throw new IOException(
                    "Signing audit timestamp is invalid", failure);
        }
    }
}
