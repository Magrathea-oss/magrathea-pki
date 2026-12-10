package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.infrastructure.kms.audit.events.CommittedKeyAuditRecord;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.InvalidAesKeyUseAuditEventException;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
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
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * Serialization and deserialization of key audit outbox frames.
 * <p>
 * Handles multiple frame versions: legacy (v1), destruction-aware (v2), terminal (v3),
 * and AES key-use (v4).
 */
final class KeyAuditRecordSerializer {
    static final int MAGIC = 0x4d4b414f; // MKAO
    static final short FORMAT_VERSION = 1;
    static final short HEADER_BYTES = 8;
    static final short LEGACY_FRAME_VERSION = 1;
    static final short DESTRUCTION_FRAME_VERSION = 2;
    static final short FRAME_VERSION = 3;
    static final short KEY_USE_FRAME_VERSION = 4;
    static final int CHECKSUM_BYTES = 32;
    static final int MAX_EVENT_TYPE_BYTES = 32;
    static final int MAX_HANDLE_BYTES = 255;
    static final int MAX_CALLER_IDENTITY_BYTES = 512;
    static final int MAX_CORRELATION_IDENTITY_BYTES = 512;
    static final int MAX_OPERATION_ID_BYTES = 255;
    static final int MAX_ASSURANCE_SCOPE_BYTES = 1024;
    static final int MAX_TERMINAL_OUTCOME_BYTES = 32;
    static final int MAX_OPERATION_BYTES = 16;
    static final int MAX_SCHEME_BYTES = 32;
    static final int MAX_KEY_USE_OUTCOME_BYTES = 16;
    static final int MAX_FRAME_BYTES = 4 * 1024;

    /**
     * Encodes a key audit event into a checksummed frame.
     */
    // @TODO: replace with proper FORMAT parser/encoder
    byte[] encodeFrame(KeyAuditEvent event) throws IOException {
        byte[] eventType = utf8(event.type().name(), MAX_EVENT_TYPE_BYTES, "event type");
        byte[] handle = utf8(event.keyHandle().token(), MAX_HANDLE_BYTES, "key handle");
        byte[] caller = utf8(event.callerIdentity(),
                MAX_CALLER_IDENTITY_BYTES, "caller identity");
        byte[] correlation = new byte[0];
        byte[] operationId = optionalUtf8(
                event.destructionOperationId() == null ? null
                        : event.destructionOperationId().token(),
                MAX_OPERATION_ID_BYTES, "destruction operation identity");
        byte[] assuranceScope = optionalUtf8(
                event.assuranceScope(), MAX_ASSURANCE_SCOPE_BYTES, "assurance scope");
        byte[] terminalOutcome = optionalUtf8(
                event.terminalOutcome() == null ? null
                        : event.terminalOutcome().name(),
                MAX_TERMINAL_OUTCOME_BYTES, "terminal outcome");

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
        return ByteBuffer.allocate(Integer.BYTES + frameLength)
                .put(checksummed.array()).put(checksum).array();
    }

    /**
     * Encodes an AES key-use event into a checksummed frame.
     */
    // @TODO: replace with proper FORMAT parser/encoder
    byte[] encodeKeyUseFrame(AesKeyUseAuditEvent event) throws IOException {
        byte[] eventType = utf8(event.type().name(),
                MAX_EVENT_TYPE_BYTES, "event type");
        byte[] handle = utf8(event.keyHandle().token(),
                MAX_HANDLE_BYTES, "key handle");
        byte[] caller;
        try {
            caller = utf8(event.callerIdentity(),
                    MAX_CALLER_IDENTITY_BYTES, "caller identity");
        } catch (IOException invalidCallerIdentity) {
            throw InvalidAesKeyUseAuditEventException.invalidCallerIdentity();
        }
        byte[] operation = utf8(event.policyOperation().name(),
                MAX_OPERATION_BYTES, "operation");
        byte[] scheme = utf8(event.encryptionScheme().name(),
                MAX_SCHEME_BYTES, "scheme");
        byte[] outcome = utf8(event.outcome().name(),
                MAX_KEY_USE_OUTCOME_BYTES, "outcome");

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
                .put(checksummed.array()).put(checksum).array();
    }

    /**
     * Decodes a frame into either a key audit record or a key-use event.
     */
    // @TODO: replace with proper FORMAT parser/encoder
    DecodedFrame decodeFrame(byte[] frame) throws IOException {
        int checksumOffset = frame.length - CHECKSUM_BYTES;
        byte[] expectedChecksum = sha256(Arrays.copyOf(frame, checksumOffset));
        byte[] actualChecksum = Arrays.copyOfRange(
                frame, checksumOffset, frame.length);
        if (!MessageDigest.isEqual(expectedChecksum, actualChecksum)) {
            throw new IOException("Audit frame checksum mismatch");
        }
        try (DataInputStream input = new DataInputStream(
                new ByteArrayInputStream(
                        frame, Integer.BYTES,
                        checksumOffset - Integer.BYTES))) {
            short frameVersion = input.readShort();
            if (frameVersion == KEY_USE_FRAME_VERSION) {
                return new DecodedFrame(
                        null, decodeKeyUsePayload(input));
            }
            if (frameVersion != LEGACY_FRAME_VERSION
                    && frameVersion != DESTRUCTION_FRAME_VERSION
                    && frameVersion != FRAME_VERSION) {
                throw new IOException(
                        "Unsupported audit frame version");
            }
            String eventType = readBounded(input, MAX_EVENT_TYPE_BYTES, "event type");
            String handle = readBounded(input, MAX_HANDLE_BYTES, "key handle");
            String caller = readBounded(input, MAX_CALLER_IDENTITY_BYTES, "caller identity");
            readBounded(input, MAX_CORRELATION_IDENTITY_BYTES, "correlation identity");
            String operationId = frameVersion >= DESTRUCTION_FRAME_VERSION
                    ? readBounded(input, MAX_OPERATION_ID_BYTES,
                    "destruction operation identity")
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
                throw new IOException(
                        "Audit frame contains unexpected trailing payload");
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
                    throw new IllegalArgumentException(
                            "Non-destruction event carries destruction fields");
                }
                return new DecodedFrame(
                        new CommittedKeyAuditRecord(
                                type,
                                new KeyHandle(handle),
                                caller,
                                Instant.ofEpochSecond(epochSecond, nano),
                                operationId.isEmpty()
                                        ? null
                                        : new DestructionOperationId(operationId),
                                assuranceScope.isEmpty() ? null : assuranceScope,
                                terminalOutcome.isEmpty()
                                        ? null
                                        : KeyDestructionAuditOutcome.valueOf(
                                        terminalOutcome)),
                        null);
            } catch (IllegalArgumentException | DateTimeException failure) {
                throw new IOException(
                        "Audit frame contains unsupported event data", failure);
            }
        } catch (EOFException failure) {
            throw new IOException(
                    "Audit frame payload is truncated", failure);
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
            throw new IOException(
                    "AES key-use audit frame contains unexpected trailing payload");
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
                throw new IllegalArgumentException(
                        "AES key-use audit fields are inconsistent");
            }
            AesKeyUseAuditEvent event = new AesKeyUseAuditEvent(
                    new KeyHandle(handle), caller,
                    typedOperation, typedScheme,
                    Instant.ofEpochSecond(epochSecond, nano));
            if (event.type() != type || event.outcome() != typedOutcome) {
                throw new IllegalArgumentException(
                        "AES key-use audit event is inconsistent");
            }
            return event;
        } catch (IllegalArgumentException | DateTimeException failure) {
            throw new IOException(
                    "AES key-use audit frame contains unsupported data", failure);
        }
    }

    byte[] sha256(byte[] value) throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IOException("SHA-256 is unavailable", impossible);
        }
    }

    // --- Wire helpers ---

    private static byte[] utf8(String value, int maximum, String role)
            throws IOException {
        try {
            ByteBuffer strict = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(Objects.requireNonNull(value, role)));
            byte[] encoded = new byte[strict.remaining()];
            strict.get(encoded);
            if (encoded.length == 0 || encoded.length > maximum) {
                throw new IOException("Audit " + role + " is outside supported bounds");
            }
            return encoded;
        } catch (CharacterCodingException failure) {
            throw new IOException("Audit " + role + " is not strict UTF-8", failure);
        }
    }

    private static byte[] optionalUtf8(
            String value, int maximum, String role) throws IOException {
        if (value == null) {
            return new byte[0];
        }
        return utf8(value, maximum, role);
    }

    static void writeBounded(DataOutputStream output, byte[] value) throws IOException {
        output.writeShort(value.length);
        output.write(value);
    }

    static String readBounded(
            DataInputStream input, int maximum, String role) throws IOException {
        int length = input.readUnsignedShort();
        if (length > maximum) {
            throw new IOException(
                    "Audit " + role + " exceeds supported bound");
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
            throw new IOException(
                    "Audit " + role + " is not valid UTF-8", failure);
        }
    }

    // --- Data records ---

    record DecodedFrame(
            CommittedKeyAuditRecord keyAuditRecord,
            AesKeyUseAuditEvent keyUseEvent) {
    }
}
