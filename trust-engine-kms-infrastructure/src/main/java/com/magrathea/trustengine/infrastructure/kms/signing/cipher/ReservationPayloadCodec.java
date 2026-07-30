package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.time.Instant;

/**
 * Encodes and decodes reservation payloads in signing-result journal frames.
 */
public final class ReservationPayloadCodec {
    private ReservationPayloadCodec() {
    }

    /**
     * Encodes a reservation payload. Returns legacy marker if {@code initialRequestTime} is null.
     */
    public static byte[] encode(Instant initialRequestTime) {
        if (initialRequestTime == null) {
            return new byte[] {FrameConstants.LEGACY_RESERVATION_MARKER};
        }
        return ByteBuffer.allocate(FrameConstants.TIMED_RESERVATION_PLAINTEXT_BYTES)
                .put(FrameConstants.TIMED_RESERVATION_PAYLOAD_VERSION)
                .put(InstantCodec.encodedInstant(initialRequestTime))
                .array();
    }

    /**
     * Decodes a reservation payload. Returns null for legacy marker.
     */
    public static Instant decode(byte[] plaintext) throws IOException {
        try {
            if (plaintext.length == Byte.BYTES
                    && plaintext[0] == FrameConstants.LEGACY_RESERVATION_MARKER) {
                return null;
            }
            if (plaintext.length != FrameConstants.TIMED_RESERVATION_PLAINTEXT_BYTES) {
                throw new IOException("Invalid reservation payload length");
            }
            ByteBuffer input = ByteBuffer.wrap(plaintext);
            if (input.get() != FrameConstants.TIMED_RESERVATION_PAYLOAD_VERSION) {
                throw new IOException("Invalid reservation payload version");
            }
            return InstantCodec.readInstant(input);
        } catch (BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed reservation payload", failure);
        }
    }
}
