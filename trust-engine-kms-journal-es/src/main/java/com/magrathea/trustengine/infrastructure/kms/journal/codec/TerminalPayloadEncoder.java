package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.InstantCodec;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Encodes terminal payloads using {@code DataBuffer}.
 */
public final class TerminalPayloadEncoder {
    private TerminalPayloadEncoder() {}

    public static byte[] encode(
            SigningRequestBinding b, SigningTerminalResult r,
            String ic, java.time.Instant irt, java.time.Instant ct) throws IOException {
        DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
        DataBuffer buf = factory.allocateBuffer(
                FrameConstants.MAX_TERMINAL_PLAINTEXT_BYTES + 128);
        buf.write(ic == null ? FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION
                : FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION);
        if (ic != null) {
            writeBounded(buf, ic.getBytes(StandardCharsets.US_ASCII),
                    FrameConstants.COMMITMENT_BYTES);
            writeBounded(buf, InstantCodec.encodedInstant(irt),
                    Long.BYTES + Integer.BYTES);
            writeBounded(buf, InstantCodec.encodedInstant(ct),
                    Long.BYTES + Integer.BYTES);
        }
        writeBounded(buf, b.callerIdentity().getBytes(StandardCharsets.UTF_8),
                FrameConstants.MAX_CALLER_IDENTITY_BYTES);
        writeBounded(buf, b.keyHandle().token().getBytes(StandardCharsets.UTF_8),
                FrameConstants.MAX_KEY_HANDLE_BYTES);
        writeBounded(buf, b.operationKind().wireToken()
                        .getBytes(StandardCharsets.US_ASCII),
                FrameConstants.MAX_OPERATION_KIND_BYTES);
        writeBounded(buf, b.signingScheme().wireToken()
                        .getBytes(StandardCharsets.US_ASCII),
                FrameConstants.MAX_SIGNING_SCHEME_BYTES);
        writeBounded(buf, b.fingerprint().bytes(),
                FrameConstants.REQUEST_FINGERPRINT_BYTES);
        writeBounded(buf, ResultCodec.encode(r),
                FrameConstants.MAX_RESULT_PLAINTEXT_BYTES);

        byte[] pt = new byte[buf.readableByteCount()];
        buf.read(pt);
        if (pt.length > FrameConstants.MAX_TERMINAL_PLAINTEXT_BYTES)
            throw new IOException("Signing terminal payload exceeds plaintext bound");
        return pt;
    }

    private static void writeBounded(DataBuffer output, byte[] value, int maximum)
            throws IOException {
        if (value.length > maximum || value.length > Short.MAX_VALUE)
            throw new IOException("Signing terminal field exceeds bound");
        output.write(java.nio.ByteBuffer.allocate(Short.BYTES)
                .putShort((short) value.length).array());
        output.write(value);
    }
}
