package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Set;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Frame encryption, decryption, and payload serialization for the signing-result journal.
 * <p>
 * Handles AES-256-GCM authenticated encryption of frames, payload encoding/decoding,
 * nonce management, commitment computation, and request-binding HMAC.
 */
public final class JournalFrameCipher {
    public static final int GCM_NONCE_BYTES = 12;
    static final int GCM_TAG_BITS = 128;
    static final int REQUEST_BINDING_BYTES = 32;
    static final int REQUEST_FINGERPRINT_BYTES = 32;
    static final int MAX_OPERATION_ID_BYTES = 64;
    static final int MAX_RESULT_PLAINTEXT_BYTES = 128;
    static final int MAX_TERMINAL_PLAINTEXT_BYTES = 1024;
    static final int MAX_CALLER_IDENTITY_BYTES = 512;
    static final int MAX_KEY_HANDLE_BYTES = 255;
    static final int MAX_OPERATION_KIND_BYTES = 32;
    static final int MAX_SIGNING_SCHEME_BYTES = 64;
    static final short FRAME_VERSION = 1;
    static final short TERMINAL_RESULT_FRAME = 1;
    static final short RESERVATION_FRAME = 2;
    static final short PRIMARY_RESULT_SEGMENT = 3;
    static final short RECOVERY_RESULT_SEGMENT = 4;
    static final short PRIMARY_RESERVATION_SEGMENT = 5;
    static final short RECOVERY_RESERVATION_SEGMENT = 6;
    static final byte LEGACY_RESERVATION_MARKER = 1;
    static final byte TIMED_RESERVATION_PAYLOAD_VERSION = 2;
    static final int TIMED_RESERVATION_PLAINTEXT_BYTES =
            Byte.BYTES + Long.BYTES + Integer.BYTES;
    static final byte LEGACY_TERMINAL_PAYLOAD_VERSION = 1;
    static final byte LINKED_TERMINAL_PAYLOAD_VERSION = 2;
    static final byte TIMED_LINKED_TERMINAL_PAYLOAD_VERSION = 3;
    static final int COMMITMENT_BYTES = 64;
    static final byte SUCCESS_RESULT = 1;
    static final byte FAILURE_RESULT = 2;
    static final byte UNCERTAIN_RESULT = 3;
    static final int MAX_FRAME_BYTES = 2048;
    static final byte[] BINDING_DOMAIN =
            "MAG_MSRJ_REQUEST_BINDING_V1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] RESERVATION_COMMITMENT_DOMAIN =
            "MAG_MSRJ_RESERVATION_FRAME_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] FIXED_RESERVATION_COMMITMENT_DOMAIN =
            "MAG_MSRJ_FIXED_RESERVATION_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] TIMED_RESERVATION_COMMITMENT_DOMAIN =
            "MAG_MSRJ_TIMED_RESERVATION_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);
    static final byte[] TERMINAL_COMMITMENT_DOMAIN =
            "MAG_MSRJ_TERMINAL_FRAME_COMMITMENT_V1".getBytes(StandardCharsets.US_ASCII);

    private final SecureRandom secureRandom;

    JournalFrameCipher(SecureRandom secureRandom) {
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
    }

    /**
     * Encrypts a frame payload using AES-256-GCM with an authenticated AAD header.
     */
    byte[] encryptFrame(
            long sequence,
            short frameType,
            SigningOperationId operationId,
            byte[] bindingTag,
            byte[] plaintext,
            byte[] nonce,
            SigningResultJournalKeys keys) throws GeneralSecurityException, IOException {
        byte[] keyIdentifier = boundedUtf8(
                keys.keyIdentifier(), SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES,
                "key identifier");
        byte[] operationToken = boundedUtf8(
                operationId.token(), MAX_OPERATION_ID_BYTES, "operation identity");
        int ciphertextLength = plaintext.length + GCM_TAG_BITS / Byte.SIZE;
        int aadLength = Integer.BYTES
                + Short.BYTES + Short.BYTES + Long.BYTES
                + Short.BYTES + keyIdentifier.length
                + Short.BYTES + operationToken.length
                + Short.BYTES + bindingTag.length
                + Short.BYTES + Integer.BYTES;
        int frameLength = Integer.BYTES + aadLength + nonce.length + ciphertextLength;
        if (Integer.BYTES + frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Signing-result frame exceeds bound");
        }

        ByteBuffer aadBuffer = ByteBuffer.allocate(aadLength);
        aadBuffer.putInt(frameLength)
                .putShort(FRAME_VERSION)
                .putShort(frameType)
                .putLong(sequence);
        putBounded(aadBuffer, keyIdentifier);
        putBounded(aadBuffer, operationToken);
        putBounded(aadBuffer, bindingTag);
        aadBuffer.putShort((short) nonce.length).putInt(ciphertextLength);
        byte[] aad = aadBuffer.array();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(keys.encryptionKey(), "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce));
        cipher.updateAAD(aad);
        byte[] ciphertext = cipher.doFinal(plaintext);

        ByteBuffer frame = ByteBuffer.allocate(Integer.BYTES + frameLength);
        frame.putInt(frameLength).putInt(aad.length).put(aad).put(nonce).put(ciphertext);
        return frame.array();
    }

    /**
     * Decrypts a frame and returns the parsed components.
     */
    JournalDecryptedFrame decryptFrame(
            byte[] frame,
            long expectedSequence,
            SigningResultJournalKeys keys) throws GeneralSecurityException, IOException {
        try {
            ByteBuffer input = ByteBuffer.wrap(frame);
            int frameLength = input.getInt();
            if (frameLength != input.remaining()) {
                throw new IOException("Frame length mismatch");
            }
            int aadLength = input.getInt();
            if (aadLength <= 0
                    || aadLength > frameLength - Integer.BYTES - GCM_NONCE_BYTES - 16) {
                throw new IOException("Invalid AAD length");
            }
            byte[] aad = new byte[aadLength];
            input.get(aad);
            JournalParsedAad parsedAad = parseAad(aad, frameLength, expectedSequence);
            if (input.remaining() != parsedAad.nonceLength() + parsedAad.ciphertextLength()) {
                throw new IOException("Frame payload length mismatch");
            }
            byte[] nonce = new byte[parsedAad.nonceLength()];
            input.get(nonce);
            byte[] ciphertext = new byte[parsedAad.ciphertextLength()];
            input.get(ciphertext);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(keys.encryptionKey(), "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            cipher.updateAAD(aad);
            byte[] plaintext;
            try {
                plaintext = cipher.doFinal(ciphertext);
            } catch (AEADBadTagException authenticationFailure) {
                throw new IOException("Frame authentication failure");
            }
            return new JournalDecryptedFrame(
                    parsedAad.frameType(),
                    parsedAad.keyIdentifier(),
                    parsedAad.operationId(),
                    parsedAad.requestBindingTag(),
                    nonce,
                    plaintext);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed frame", failure);
        }
    }

    /**
     * Parses the AAD portion of a frame.
     */
    JournalParsedAad parseAad(byte[] aad, int frameLength, long expectedSequence) throws IOException {
        try {
            ByteBuffer input = ByteBuffer.wrap(aad);
            if (input.getInt() != frameLength || input.getShort() != FRAME_VERSION) {
                throw new IOException("AAD frame length or version mismatch");
            }
            short frameType = input.getShort();
            if ((frameType != TERMINAL_RESULT_FRAME
                            && frameType != RESERVATION_FRAME
                            && frameType != PRIMARY_RESULT_SEGMENT
                            && frameType != RECOVERY_RESULT_SEGMENT
                            && frameType != PRIMARY_RESERVATION_SEGMENT
                            && frameType != RECOVERY_RESERVATION_SEGMENT)
                    || input.getLong() != expectedSequence) {
                throw new IOException("AAD frame type or sequence mismatch");
            }
            String keyIdentifier = readBoundedUtf8(
                    input, SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES);
            SigningOperationId operationId = new SigningOperationId(
                    readBoundedUtf8(input, MAX_OPERATION_ID_BYTES));
            byte[] requestBindingTag = readBounded(input, REQUEST_BINDING_BYTES);
            if (requestBindingTag.length != REQUEST_BINDING_BYTES) {
                throw new IOException("AAD binding tag length mismatch");
            }
            int nonceLength = Short.toUnsignedInt(input.getShort());
            int ciphertextLength = input.getInt();
            int maximumPlaintextBytes = isReservationFrame(frameType)
                    ? TIMED_RESERVATION_PLAINTEXT_BYTES
                    : MAX_TERMINAL_PLAINTEXT_BYTES;
            if (nonceLength != GCM_NONCE_BYTES
                    || ciphertextLength < GCM_TAG_BITS / Byte.SIZE
                    || ciphertextLength > maximumPlaintextBytes + GCM_TAG_BITS / Byte.SIZE
                    || input.hasRemaining()) {
                throw new IOException("AAD nonce or ciphertext length mismatch");
            }
            return new JournalParsedAad(
                    frameType,
                    keyIdentifier,
                    operationId,
                    requestBindingTag,
                    nonceLength,
                    ciphertextLength);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed AAD", failure);
        }
    }

    /**
     * Computes the request-binding HMAC tag.
     */
    byte[] requestBindingTag(SigningRequestBinding binding, byte[] key)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream canonicalBytes = new ByteArrayOutputStream();
        try (DataOutputStream canonical = new DataOutputStream(canonicalBytes)) {
            writeCanonical(canonical, BINDING_DOMAIN);
            writeCanonical(canonical,
                    binding.operationId().token().getBytes(StandardCharsets.US_ASCII));
            writeCanonical(canonical,
                    binding.callerIdentity().getBytes(StandardCharsets.UTF_8));
            writeCanonical(canonical,
                    binding.keyHandle().token().getBytes(StandardCharsets.UTF_8));
            writeCanonical(canonical,
                    binding.operationKind().wireToken().getBytes(StandardCharsets.US_ASCII));
            writeCanonical(canonical,
                    binding.signingScheme().wireToken().getBytes(StandardCharsets.US_ASCII));
            writeCanonical(canonical, binding.fingerprint().bytes());
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(canonicalBytes.toByteArray());
    }

    /**
     * Generates a unique nonce that is not in the existing set.
     */
    byte[] uniqueNonce(Set<String> existingNonces) {
        byte[] nonce = new byte[GCM_NONCE_BYTES];
        do {
            secureRandom.nextBytes(nonce);
        } while (existingNonces.contains(HexFormat.of().formatHex(nonce)));
        return nonce;
    }

    // --- Frame size estimation ---

    int frameSize(
            String keyIdentifier,
            SigningOperationId operationId,
            int plaintextBytes) throws IOException {
        byte[] encodedKeyIdentifier = boundedUtf8(
                keyIdentifier, SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES,
                "key identifier");
        byte[] operationToken = boundedUtf8(
                operationId.token(), MAX_OPERATION_ID_BYTES, "operation identity");
        int aadLength = Integer.BYTES
                + Short.BYTES + Short.BYTES + Long.BYTES
                + Short.BYTES + encodedKeyIdentifier.length
                + Short.BYTES + operationToken.length
                + Short.BYTES + REQUEST_BINDING_BYTES
                + Short.BYTES + Integer.BYTES;
        int ciphertextLength = plaintextBytes + GCM_TAG_BITS / Byte.SIZE;
        return Integer.BYTES + Integer.BYTES + aadLength + GCM_NONCE_BYTES + ciphertextLength;
    }

    // --- Reservation payload encoding/decoding ---

    byte[] encodeReservationPayload(Instant initialRequestTime) {
        if (initialRequestTime == null) {
            return new byte[] {LEGACY_RESERVATION_MARKER};
        }
        return ByteBuffer.allocate(TIMED_RESERVATION_PLAINTEXT_BYTES)
                .put(TIMED_RESERVATION_PAYLOAD_VERSION)
                .put(encodedInstant(initialRequestTime))
                .array();
    }

    Instant decodeReservationPayload(byte[] plaintext) throws IOException {
        try {
            if (plaintext.length == Byte.BYTES
                    && plaintext[0] == LEGACY_RESERVATION_MARKER) {
                return null;
            }
            if (plaintext.length != TIMED_RESERVATION_PLAINTEXT_BYTES) {
                throw new IOException("Invalid reservation payload length");
            }
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            if (input.get() != TIMED_RESERVATION_PAYLOAD_VERSION) {
                throw new IOException("Invalid reservation payload version");
            }
            return readInstant(input);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed reservation payload", failure);
        }
    }

    // --- Terminal payload encoding/decoding ---

    byte[] encodeTerminalPayload(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) throws IOException {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(encoded)) {
            output.writeByte(intentCommitment == null
                    ? LEGACY_TERMINAL_PAYLOAD_VERSION
                    : TIMED_LINKED_TERMINAL_PAYLOAD_VERSION);
            if (intentCommitment != null) {
                writeBounded(
                        output,
                        intentCommitment.getBytes(StandardCharsets.US_ASCII),
                        COMMITMENT_BYTES);
                output.write(encodedInstant(initialRequestTime));
                output.write(encodedInstant(completionTime));
            }
            writeBounded(output, binding.callerIdentity().getBytes(StandardCharsets.UTF_8),
                    MAX_CALLER_IDENTITY_BYTES);
            writeBounded(output, binding.keyHandle().token().getBytes(StandardCharsets.UTF_8),
                    MAX_KEY_HANDLE_BYTES);
            writeBounded(output,
                    binding.operationKind().wireToken().getBytes(StandardCharsets.US_ASCII),
                    MAX_OPERATION_KIND_BYTES);
            writeBounded(output,
                    binding.signingScheme().wireToken().getBytes(StandardCharsets.US_ASCII),
                    MAX_SIGNING_SCHEME_BYTES);
            writeBounded(output, binding.fingerprint().bytes(), REQUEST_FINGERPRINT_BYTES);
            writeBounded(output, encodeResult(result), MAX_RESULT_PLAINTEXT_BYTES);
        }
        byte[] plaintext = encoded.toByteArray();
        if (plaintext.length > MAX_TERMINAL_PLAINTEXT_BYTES) {
            throw new IOException("Signing terminal payload exceeds plaintext bound");
        }
        return plaintext;
    }

    JournalDecodedTerminal decodeTerminalPayload(
            SigningOperationId operationId,
            byte[] plaintext) throws IOException {
        try {
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            byte payloadVersion = input.get();
            if (payloadVersion != LEGACY_TERMINAL_PAYLOAD_VERSION
                    && payloadVersion != LINKED_TERMINAL_PAYLOAD_VERSION
                    && payloadVersion != TIMED_LINKED_TERMINAL_PAYLOAD_VERSION) {
                throw new IOException("Unsupported terminal payload version");
            }
            boolean linked = payloadVersion == LINKED_TERMINAL_PAYLOAD_VERSION
                    || payloadVersion == TIMED_LINKED_TERMINAL_PAYLOAD_VERSION;
            String intentCommitment = linked
                    ? new String(readBounded(input, COMMITMENT_BYTES),
                    StandardCharsets.US_ASCII)
                    : null;
            if (intentCommitment != null) {
                requireCommitment(intentCommitment);
            }
            Instant initialRequestTime =
                    payloadVersion == TIMED_LINKED_TERMINAL_PAYLOAD_VERSION
                            ? readInstant(input) : null;
            Instant completionTime =
                    payloadVersion == TIMED_LINKED_TERMINAL_PAYLOAD_VERSION
                            ? readInstant(input) : null;
            String callerIdentity = new String(
                    readBounded(input, MAX_CALLER_IDENTITY_BYTES), StandardCharsets.UTF_8);
            KeyHandle keyHandle = new KeyHandle(new String(
                    readBounded(input, MAX_KEY_HANDLE_BYTES), StandardCharsets.UTF_8));
            SigningOperationKind operationKind = SigningOperationKind.findByWireToken(
                            new String(readBounded(input, MAX_OPERATION_KIND_BYTES),
                                    StandardCharsets.US_ASCII))
                    .orElseThrow(() -> new IOException("Unknown operation kind"));
            SigningScheme signingScheme = SigningScheme.findByWireToken(
                            new String(readBounded(input, MAX_SIGNING_SCHEME_BYTES),
                                    StandardCharsets.US_ASCII))
                    .orElseThrow(() -> new IOException("Unknown signing scheme"));
            SigningRequestFingerprint fingerprint = new SigningRequestFingerprint(
                    readBounded(input, REQUEST_FINGERPRINT_BYTES));
            SigningTerminalResult result = decodeResult(
                    readBounded(input, MAX_RESULT_PLAINTEXT_BYTES));
            if (input.hasRemaining()) {
                throw new IOException("Terminal payload has trailing data");
            }
            return new JournalDecodedTerminal(
                    new SigningRequestBinding(
                            operationId, callerIdentity, keyHandle,
                            operationKind, signingScheme, fingerprint),
                    result, intentCommitment, initialRequestTime, completionTime);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed terminal payload", failure);
        }
    }

    // --- Result encoding/decoding ---

    byte[] encodeResult(SigningTerminalResult result) throws IOException {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(encoded)) {
            switch (result) {
                case SigningSuccessResult success -> {
                    output.writeByte(SUCCESS_RESULT);
                    byte[] signature = success.derSignature();
                    output.writeShort(signature.length);
                    output.write(signature);
                }
                case SigningFailureResult failure -> {
                    output.writeByte(FAILURE_RESULT);
                    byte[] code = failure.code().wireToken()
                            .getBytes(StandardCharsets.US_ASCII);
                    output.writeShort(code.length);
                    output.write(code);
                }
                case SigningUncertainResult ignored -> output.writeByte(UNCERTAIN_RESULT);
            }
        }
        byte[] plaintext = encoded.toByteArray();
        if (plaintext.length > MAX_RESULT_PLAINTEXT_BYTES) {
            throw new IOException("Signing result exceeds plaintext bound");
        }
        return plaintext;
    }

    SigningTerminalResult decodeResult(byte[] plaintext) throws IOException {
        try {
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            int resultType = Byte.toUnsignedInt(input.get());
            return switch (resultType) {
                case SUCCESS_RESULT -> new SigningSuccessResult(readBounded(input, 72));
                case FAILURE_RESULT -> {
                    String token = new String(readBounded(input, 64),
                            StandardCharsets.US_ASCII);
                    yield new SigningFailureResult(SigningFailureCode.findByWireToken(token)
                            .orElseThrow(() -> new IOException("Unknown failure code")));
                }
                case UNCERTAIN_RESULT -> new SigningUncertainResult();
                default -> throw new IOException("Unknown result type");
            };
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed result payload", failure);
        }
    }

    // --- Commitment computation ---

    String frameCommitment(byte[] domain, byte[] frame) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(domain);
            digest.update(frame);
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    String fixedReservationCommitment(
            String keyIdentifier,
            SigningOperationId operationId,
            byte[] requestBindingTag,
            int terminalCapacityBytes,
            Instant initialRequestTime) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(initialRequestTime == null
                    ? FIXED_RESERVATION_COMMITMENT_DOMAIN
                    : TIMED_RESERVATION_COMMITMENT_DOMAIN);
            updateCanonical(digest, keyIdentifier.getBytes(StandardCharsets.UTF_8));
            updateCanonical(digest,
                    operationId.token().getBytes(StandardCharsets.US_ASCII));
            updateCanonical(digest, requestBindingTag);
            digest.update(ByteBuffer.allocate(Integer.BYTES)
                    .putInt(terminalCapacityBytes).array());
            if (initialRequestTime != null) {
                digest.update(encodedInstant(initialRequestTime));
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    void requireCommitment(String commitment) throws IOException {
        if (commitment == null || !commitment.matches("[0-9a-f]{64}")) {
            throw new IOException("Invalid commitment format");
        }
    }

    // --- Wire-primitive helpers ---

    private static byte[] boundedUtf8(String value, int maximum, String role) throws IOException {
        byte[] encoded = Objects.requireNonNull(value, role).getBytes(StandardCharsets.UTF_8);
        if (encoded.length == 0 || encoded.length > maximum) {
            throw new IOException("Signing-result " + role + " exceeds bound");
        }
        return encoded;
    }

    private static String readBoundedUtf8(ByteBuffer input, int maximum) throws IOException {
        return new String(readBounded(input, maximum), StandardCharsets.UTF_8);
    }

    private static byte[] readBounded(ByteBuffer input, int maximum) throws IOException {
        int length = Short.toUnsignedInt(input.getShort());
        if (length > maximum || input.remaining() < length) {
            throw new IOException("Bounded field length exceeds maximum");
        }
        byte[] value = new byte[length];
        input.get(value);
        return value;
    }

    private static void putBounded(ByteBuffer output, byte[] value) {
        output.putShort((short) value.length).put(value);
    }

    private static void writeBounded(DataOutputStream output, byte[] value, int maximum)
            throws IOException {
        if (value.length > maximum || value.length > Short.MAX_VALUE) {
            throw new IOException("Signing terminal field exceeds bound");
        }
        output.writeShort(value.length);
        output.write(value);
    }

    private static void writeCanonical(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static void updateCanonical(MessageDigest digest, byte[] value) {
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value.length).array());
        digest.update(value);
    }

    private static byte[] encodedInstant(Instant value) {
        return ByteBuffer.allocate(Long.BYTES + Integer.BYTES)
                .putLong(value.getEpochSecond())
                .putInt(value.getNano())
                .array();
    }

    private static Instant readInstant(ByteBuffer input) throws IOException {
        try {
            return Instant.ofEpochSecond(input.getLong(), input.getInt());
        } catch (RuntimeException invalid) {
            throw new IOException("Invalid instant encoding", invalid);
        }
    }

    static boolean isReservationFrame(short frameType) {
        return frameType == RESERVATION_FRAME
                || frameType == PRIMARY_RESERVATION_SEGMENT
                || frameType == RECOVERY_RESERVATION_SEGMENT;
    }

    // --- Data records ---

    record JournalParsedAad(
            short frameType,
            String keyIdentifier,
            SigningOperationId operationId,
            byte[] requestBindingTag,
            int nonceLength,
            int ciphertextLength) {
    }

    record JournalDecryptedFrame(
            short frameType,
            String keyIdentifier,
            SigningOperationId operationId,
            byte[] requestBindingTag,
            byte[] nonce,
            byte[] plaintext) {
    }

    record JournalDecodedTerminal(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) {
    }
}
