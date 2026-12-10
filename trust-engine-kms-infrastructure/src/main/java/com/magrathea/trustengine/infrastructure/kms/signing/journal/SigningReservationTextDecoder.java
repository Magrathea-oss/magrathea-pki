package com.magrathea.trustengine.infrastructure.kms.signing.journal;

import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/** Strict decoder for persisted reservation metadata text fields. */
final class SigningReservationTextDecoder {
    private SigningReservationTextDecoder() { }

    static String ascii(byte[] bytes) {
        return decode(bytes, StandardCharsets.US_ASCII);
    }

    static String utf8(byte[] bytes, int maximumBytes) {
        if (bytes.length == 0 || bytes.length > maximumBytes) {
            throw new SigningJournalIntegrityException();
        }
        return decode(bytes, StandardCharsets.UTF_8);
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static String decode(byte[] bytes, Charset charset) {
        try {
            return charset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException malformed) {
            throw new SigningJournalIntegrityException();
        }
    }
}
