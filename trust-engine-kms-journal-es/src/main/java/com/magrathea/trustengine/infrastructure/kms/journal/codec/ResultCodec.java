package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.io.IOException;

/**
 * Facade over {@link ResultEncoder} and {@link ResultDecoder}.
 */
public final class ResultCodec {
    private ResultCodec() {}

    public static byte[] encode(SigningTerminalResult result) throws IOException {
        return ResultEncoder.encode(result);
    }

    public static SigningTerminalResult decode(byte[] plaintext) throws IOException {
        return ResultDecoder.decode(plaintext);
    }
}
