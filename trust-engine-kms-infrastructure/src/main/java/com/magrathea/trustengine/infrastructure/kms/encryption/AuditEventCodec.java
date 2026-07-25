package com.magrathea.trustengine.infrastructure.kms.encryption;

import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Stateless codec utilities for audit event string encoding.
 *
 * <p>Provides strict UTF-8 byte-length computation for caller identity strings without any domain
 * logic, adapter behavior, or application orchestration.</p>
 */
public final class AuditEventCodec {

    private AuditEventCodec() {
    }

    /**
     * Computes the strict UTF-8 byte length of a string value, rejecting malformed or unmappable
     * characters.
     *
     * @param value the string to measure; must not be null
     * @return the number of UTF-8 encoded bytes
     * @throws IllegalArgumentException if the string contains malformed or unmappable characters
     */
    public static int strictUtf8Length(String value) {
        try {
            return StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value))
                    .remaining();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Malformed UTF-8 string", e);
        }
    }
}
