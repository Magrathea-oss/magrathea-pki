package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/** Strict bounded UTF-8 decoding for event-sourced signing-journal fields. */
final class StrictUtf8FieldDecoder {
    private StrictUtf8FieldDecoder() { }

    // @TODO: replace with proper FORMAT parser/encoder
    static String decodeBounded(byte[] encoded, int maximum) throws IOException {
        if (encoded.length == 0 || encoded.length > maximum)
            throw new IOException("Bounded field length exceeds maximum");
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded))
                    .toString();
        } catch (CharacterCodingException malformedUtf8) {
            throw new IOException("Bounded field is not strict UTF-8", malformedUtf8);
        }
    }
}
