package com.magrathea.trustengine.infrastructure.kms.nonce;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;

/** Strict text-to-byte encoding shared by Nonce Authority v1 infrastructure formats. */
public final class NonceAuthorityTextEncoder {
    private NonceAuthorityTextEncoder() {}

    public static byte[] encode(String value, Charset charset) throws CharacterCodingException {
        ByteBuffer encoded = charset.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(value));
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        return bytes;
    }
}
