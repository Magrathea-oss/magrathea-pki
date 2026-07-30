package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Instant;

/**
 * Encodes and decodes {@link Instant} as epoch-second and nano-of-second.
 */
public final class InstantCodec {
    private InstantCodec() {
    }

    public static byte[] encodedInstant(Instant value) {
        return ByteBuffer.allocate(Long.BYTES + Integer.BYTES)
                .putLong(value.getEpochSecond())
                .putInt(value.getNano())
                .array();
    }

    public static Instant readInstant(ByteBuffer input) throws IOException {
        try {
            return Instant.ofEpochSecond(input.getLong(), input.getInt());
        } catch (RuntimeException invalid) {
            throw new IOException("Invalid instant encoding", invalid);
        }
    }
}
