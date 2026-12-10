package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.WireHelper;
import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import java.io.IOException;

/**
 * Decodes a {@link SigningTerminalResult} from a bounded byte array using {@code DataBuffer}.
 */
// @TODO: replace with proper journal-format parser/encoder
public final class ResultDecoder {
    private ResultDecoder() {}

    public static SigningTerminalResult decode(byte[] plaintext) throws IOException {
        try {
            DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
            DataBuffer input = factory.allocateBuffer(plaintext.length + 64);
            input.write(plaintext);
            return switch (Byte.toUnsignedInt(input.read())) {
                case FrameConstants.SUCCESS_RESULT ->
                    new SigningSuccessResult(
                            WireHelper.readBounded(input, 72));
                case FrameConstants.FAILURE_RESULT -> {
                    String token = StrictAsciiFieldDecoder.decodeBounded(
                            WireHelper.readBounded(input, 64), 64, "failure code");
                    yield new SigningFailureResult(
                            SigningFailureCode.findByWireToken(token)
                                    .orElseThrow(() -> new IOException("Unknown failure code")));
                }
                case FrameConstants.UNCERTAIN_RESULT ->
                    new SigningUncertainResult();
                default -> throw new IOException("Unknown result type");
            };
        } catch (java.nio.BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed result payload", failure);
        }
    }
}
