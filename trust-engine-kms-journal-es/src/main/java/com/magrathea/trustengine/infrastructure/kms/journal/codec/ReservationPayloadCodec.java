package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.InstantCodec;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import java.io.IOException;
import java.time.Instant;

/**
 * Encodes and decodes reservation payloads using {@code DataBuffer}.
 */
public final class ReservationPayloadCodec {
    private ReservationPayloadCodec() {}

    public static byte[] encode(Instant initialRequestTime) {
        if (initialRequestTime == null) {
            return new byte[] {FrameConstants.LEGACY_RESERVATION_MARKER};
        }
        DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
        DataBuffer buf = factory.allocateBuffer(
                FrameConstants.TIMED_RESERVATION_PLAINTEXT_BYTES + 8);
        buf.write(FrameConstants.TIMED_RESERVATION_PAYLOAD_VERSION);
        InstantCodec.writeInstant(buf, initialRequestTime);
        byte[] result = new byte[buf.readableByteCount()];
        buf.read(result);
        return result;
    }

    public static Instant decode(byte[] plaintext) throws IOException {
        try {
            if (plaintext.length == Byte.BYTES
                    && plaintext[0] == FrameConstants.LEGACY_RESERVATION_MARKER) {
                return null;
            }
            if (plaintext.length != FrameConstants.TIMED_RESERVATION_PLAINTEXT_BYTES) {
                throw new IOException("Invalid reservation payload length");
            }
            DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
            DataBuffer input = factory.allocateBuffer(plaintext.length + 8);
            input.write(plaintext);
            if (input.read() != FrameConstants.TIMED_RESERVATION_PAYLOAD_VERSION) {
                throw new IOException("Invalid reservation payload version");
            }
            return InstantCodec.readInstant(input);
        } catch (java.nio.BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed reservation payload", failure);
        }
    }
}
