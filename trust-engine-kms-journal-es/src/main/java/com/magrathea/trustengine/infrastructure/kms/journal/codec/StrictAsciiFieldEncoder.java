package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

final class StrictAsciiFieldEncoder {
    private StrictAsciiFieldEncoder() {}

    static byte[] encode(String value, String fieldName) throws IOException {
        if (value == null) {
            throw new IOException("Cannot encode null " + fieldName);
        }
        try {
            ByteBuffer encoded = StandardCharsets.US_ASCII.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException invalidAscii) {
            throw new IOException("Cannot encode " + fieldName + " as ASCII", invalidAscii);
        }
    }
}
