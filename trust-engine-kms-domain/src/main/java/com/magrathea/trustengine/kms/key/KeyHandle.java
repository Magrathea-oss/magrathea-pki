package com.magrathea.trustengine.kms.key;

import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

public record KeyHandle(String token) {
    private static final int MAX_TOKEN_UTF8_BYTES = 255;

    public KeyHandle {
        Objects.requireNonNull(token, "token must not be null");
        if (token.isEmpty()) {
            throw new InvalidKeyHandleException();
        }
        if (strictUtf8Length(token) > MAX_TOKEN_UTF8_BYTES) {
            throw new InvalidKeyHandleException();
        }
    }

    private static int strictUtf8Length(String token) {
        try {
            return StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(token))
                    .remaining();
        } catch (CharacterCodingException malformedToken) {
            throw new InvalidKeyHandleException();
        }
    }
}
