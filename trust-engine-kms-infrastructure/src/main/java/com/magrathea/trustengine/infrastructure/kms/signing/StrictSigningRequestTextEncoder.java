package com.magrathea.trustengine.infrastructure.kms.signing;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/** Strictly encodes text fields in the established signing-request fingerprint preimage. */
final class StrictSigningRequestTextEncoder {
    private StrictSigningRequestTextEncoder() { }

    static byte[] ascii(String value) {
        return encode(value, StandardCharsets.US_ASCII, Integer.MAX_VALUE);
    }

    static byte[] utf8(String value, int maximumBytes) {
        return encode(value, StandardCharsets.UTF_8, maximumBytes);
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static byte[] encode(String value, Charset charset, int maximumBytes) {
        try {
            ByteBuffer encoded = charset.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            if (bytes.length == 0 || bytes.length > maximumBytes) {
                throw new IllegalArgumentException("Signing fingerprint field is outside bounds");
            }
            return bytes;
        } catch (CharacterCodingException malformedText) {
            throw new IllegalArgumentException(
                    "Signing fingerprint field is not strict text", malformedText);
        }
    }
}
