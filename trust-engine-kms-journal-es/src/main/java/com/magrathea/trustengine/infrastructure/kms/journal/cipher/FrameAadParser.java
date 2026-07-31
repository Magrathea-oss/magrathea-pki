package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;

/**
 * Parses authenticated AAD header from a signing-result journal frame.
 */
public final class FrameAadParser {
    private FrameAadParser() {}

    public static JournalParsedAad parseAad(byte[] aad, int frameLength, long expectedSequence)
            throws IOException {
        try {
            java.nio.ByteBuffer input = java.nio.ByteBuffer.wrap(aad);
            if (input.getInt() != frameLength || input.getShort() != FrameConstants.FRAME_VERSION)
                throw new IOException("AAD frame length or version mismatch");
            short frameType = input.getShort();
            if ((frameType != FrameConstants.TERMINAL_RESULT_FRAME
                    && frameType != FrameConstants.RESERVATION_FRAME
                    && frameType != FrameConstants.PRIMARY_RESULT_SEGMENT
                    && frameType != FrameConstants.RECOVERY_RESULT_SEGMENT
                    && frameType != FrameConstants.PRIMARY_RESERVATION_SEGMENT
                    && frameType != FrameConstants.RECOVERY_RESERVATION_SEGMENT)
                    || input.getLong() != expectedSequence)
                throw new IOException("AAD frame type or sequence mismatch");
            String keyIdentifier = readBoundedUtf8FromByteBuffer(input,
                    SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES);
            SigningOperationId operationId = new SigningOperationId(
                    readBoundedUtf8FromByteBuffer(input, FrameConstants.MAX_OPERATION_ID_BYTES));
            byte[] requestBindingTag = readBoundedFromByteBuffer(input,
                    FrameConstants.REQUEST_BINDING_BYTES);
            if (requestBindingTag.length != FrameConstants.REQUEST_BINDING_BYTES)
                throw new IOException("AAD binding tag length mismatch");
            int nonceLength = Short.toUnsignedInt(input.getShort());
            int ciphertextLength = input.getInt();
            int maxPlaintext = WireStreamHelper.isReservationFrame(frameType)
                    ? FrameConstants.TIMED_RESERVATION_PLAINTEXT_BYTES
                    : FrameConstants.MAX_TERMINAL_PLAINTEXT_BYTES;
            if (nonceLength != FrameConstants.GCM_NONCE_BYTES
                    || ciphertextLength < FrameConstants.GCM_TAG_BITS / Byte.SIZE
                    || ciphertextLength > maxPlaintext + FrameConstants.GCM_TAG_BITS / Byte.SIZE
                    || input.hasRemaining())
                throw new IOException("AAD nonce or ciphertext length mismatch");
            return new JournalParsedAad(frameType, keyIdentifier, operationId,
                    requestBindingTag, nonceLength, ciphertextLength);
        } catch (java.nio.BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed AAD", failure);
        }
    }

    private static String readBoundedUtf8FromByteBuffer(java.nio.ByteBuffer input, int max)
            throws IOException {
        return new String(readBoundedFromByteBuffer(input, max),
                java.nio.charset.StandardCharsets.UTF_8);
    }

    private static byte[] readBoundedFromByteBuffer(java.nio.ByteBuffer input, int max)
            throws IOException {
        int length = Short.toUnsignedInt(input.getShort());
        if (length > max || input.remaining() < length)
            throw new IOException("Bounded field length exceeds maximum");
        byte[] value = new byte[length];
        input.get(value);
        return value;
    }
}
