package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import org.springframework.core.io.buffer.DataBuffer;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Wire-format helpers for bounded-length fields using {@code DataBuffer}.
 *
 * <p>For multi-byte primitives, serializes to/from byte arrays via {@link DataBuffer#read(byte[])}
 * and {@link DataBuffer#write(byte[])} with {@code ByteBuffer} wrapping for parsing.</p>
 */
public final class WireHelper {
    private WireHelper() {}

    public static byte[] boundedUtf8(String value, int maximum, String role) throws IOException {
        byte[] encoded;
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(Objects.requireNonNull(value, role)));
            encoded = new byte[buffer.remaining()];
            buffer.get(encoded);
        } catch (CharacterCodingException malformedUtf8) {
            throw new IOException("Signing-result " + role + " is not strict UTF-8", malformedUtf8);
        }
        if (encoded.length == 0 || encoded.length > maximum)
            throw new IOException("Signing-result " + role + " exceeds bound");
        return encoded;
    }

    public static String readBoundedUtf8(DataBuffer input, int maximum) throws IOException {
        return StrictUtf8FieldDecoder.decodeBounded(readBounded(input, maximum), maximum);
    }

    public static byte[] readBounded(DataBuffer input, int maximum) throws IOException {
        // Read the 2-byte length prefix
        byte[] lenBytes = new byte[Short.BYTES];
        input.read(lenBytes);
        int length = Short.toUnsignedInt(java.nio.ByteBuffer.wrap(lenBytes).getShort());
        if (length > maximum || input.readableByteCount() < length)
            throw new IOException("Bounded field length exceeds maximum");
        byte[] value = new byte[length];
        input.read(value);
        return value;
    }

    public static void putBounded(DataBuffer output, byte[] value) {
        byte[] lenBytes = java.nio.ByteBuffer.allocate(Short.BYTES)
                .putShort((short) value.length).array();
        output.write(lenBytes);
        output.write(value);
    }
}
