package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import org.springframework.core.io.buffer.DataBuffer;
import java.io.IOException;
import java.security.MessageDigest;

/**
 * Wire-format helpers for stream-based encoding and canonical hashing using {@code DataBuffer}.
 */
public final class WireStreamHelper {
    private WireStreamHelper() {}

    public static void writeBounded(DataBuffer output, byte[] value, int maximum)
            throws IOException {
        if (value.length > maximum || value.length > Short.MAX_VALUE)
            throw new IOException("Signing terminal field exceeds bound");
        byte[] lenBytes = java.nio.ByteBuffer.allocate(Short.BYTES)
                .putShort((short) value.length).array();
        output.write(lenBytes);
        output.write(value);
    }

    public static void writeCanonical(DataBuffer output, byte[] value) {
        byte[] lenBytes = java.nio.ByteBuffer.allocate(Integer.BYTES)
                .putInt(value.length).array();
        output.write(lenBytes);
        output.write(value);
    }

    public static void updateCanonical(MessageDigest digest, byte[] value) {
        byte[] len = java.nio.ByteBuffer.allocate(Integer.BYTES)
                .putInt(value.length).array();
        digest.update(len);
        digest.update(value);
    }

    public static boolean isReservationFrame(short frameType) {
        return frameType == FrameConstants.RESERVATION_FRAME
                || frameType == FrameConstants.PRIMARY_RESERVATION_SEGMENT
                || frameType == FrameConstants.RECOVERY_RESERVATION_SEGMENT;
    }
}
