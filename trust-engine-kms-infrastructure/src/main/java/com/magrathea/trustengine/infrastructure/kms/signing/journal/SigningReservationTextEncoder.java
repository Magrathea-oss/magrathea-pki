package com.magrathea.trustengine.infrastructure.kms.signing.journal;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/** Strict encoder for reservation metadata text fields. */
final class SigningReservationTextEncoder {
    private SigningReservationTextEncoder() { }

    static byte[] ascii(String value) {
        try {
            return encode(value, StandardCharsets.US_ASCII, Integer.MAX_VALUE);
        } catch (CharacterCodingException malformed) {
            throw new IllegalArgumentException("Invalid ASCII reservation token", malformed);
        }
    }

    static byte[] utf8(String value, int maximumBytes, String role) throws IOException {
        try {
            return encode(value, StandardCharsets.UTF_8, maximumBytes);
        } catch (CharacterCodingException | IllegalArgumentException malformed) {
            throw new IOException("Invalid UTF-8 " + role, malformed);
        }
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] encode(String value, Charset charset, int maximumBytes)
            throws CharacterCodingException {
        ByteBuffer encoded = charset.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(value));
        if (encoded.remaining() == 0 || encoded.remaining() > maximumBytes) {
            throw new IllegalArgumentException("Reservation text field is outside bounds");
        }
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        return bytes;
    }
}
