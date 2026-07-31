package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import org.springframework.core.io.buffer.DataBuffer;
import java.io.IOException;
import java.time.Instant;

/**
 * Encodes and decodes {@link Instant} as epoch-second and nano-of-second using {@code DataBuffer}.
 */
public final class InstantCodec {
    private InstantCodec() {}

    public static byte[] encodedInstant(Instant value) {
        byte[] buf = new byte[Long.BYTES + Integer.BYTES];
        java.nio.ByteBuffer.wrap(buf)
                .putLong(value.getEpochSecond())
                .putInt(value.getNano());
        return buf;
    }

    public static void writeInstant(DataBuffer output, Instant value) {
        byte[] encoded = encodedInstant(value);
        output.write(encoded);
    }

    public static Instant readInstant(DataBuffer input) throws IOException {
        try {
            byte[] buf = new byte[Long.BYTES + Integer.BYTES];
            input.read(buf);
            java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(buf);
            return Instant.ofEpochSecond(bb.getLong(), bb.getInt());
        } catch (RuntimeException invalid) {
            throw new IOException("Invalid instant encoding", invalid);
        }
    }
}
