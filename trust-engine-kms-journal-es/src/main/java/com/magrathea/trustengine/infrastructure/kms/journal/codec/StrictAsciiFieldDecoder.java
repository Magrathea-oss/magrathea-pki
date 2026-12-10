package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

// @TODO: replace with proper journal-format parser/encoder
final class StrictAsciiFieldDecoder {
    private StrictAsciiFieldDecoder() {}

    static String decodeBounded(byte[] encoded, int maximum, String fieldName)
            throws IOException {
        if (encoded.length == 0 || encoded.length > maximum) {
            throw new IOException("Bounded " + fieldName + " field length exceeds maximum");
        }
        try {
            return StandardCharsets.US_ASCII.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded))
                    .toString();
        } catch (CharacterCodingException malformedAscii) {
            throw new IOException("Bounded " + fieldName + " field is not strict ASCII", malformedAscii);
        }
    }
}
