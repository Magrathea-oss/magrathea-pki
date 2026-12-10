package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningSuccessPayload;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import java.io.IOException;

/**
 * Encodes {@link SigningTerminalResult} using {@code DataBuffer}.
 */
// @TODO: replace with proper journal-format parser/encoder
public final class ResultEncoder {
    private ResultEncoder() {}

    public static byte[] encode(SigningTerminalResult result) throws IOException {
        DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
        DataBuffer buf = factory.allocateBuffer(
                FrameConstants.MAX_RESULT_PLAINTEXT_BYTES + 64);
        switch (result) {
            case SigningSuccessPayload payload -> {
                if (!(payload instanceof SigningSuccessResult success)) {
                    throw new IOException("Unsupported signing success payload");
                }
                buf.write(FrameConstants.SUCCESS_RESULT);
                byte[] sig = success.derSignature();
                buf.write(java.nio.ByteBuffer.allocate(Short.BYTES)
                        .putShort((short) sig.length).array());
                buf.write(sig);
            }
            case SigningFailureResult f -> {
                buf.write(FrameConstants.FAILURE_RESULT);
                byte[] code = StrictAsciiFieldEncoder.encode(f.code().wireToken(), "failure code");
                buf.write(java.nio.ByteBuffer.allocate(Short.BYTES)
                        .putShort((short) code.length).array());
                buf.write(code);
            }
            case SigningUncertainResult ignored ->
                buf.write(FrameConstants.UNCERTAIN_RESULT);
        }
        byte[] pt = new byte[buf.readableByteCount()];
        buf.read(pt);
        if (pt.length > FrameConstants.MAX_RESULT_PLAINTEXT_BYTES)
            throw new IOException("Signing result exceeds plaintext bound");
        return pt;
    }
}
