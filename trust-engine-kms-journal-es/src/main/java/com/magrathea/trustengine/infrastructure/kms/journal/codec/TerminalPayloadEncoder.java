package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameCommitment;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.InstantCodec;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import java.io.IOException;

/**
 * Encodes terminal payloads using {@code DataBuffer}.
 */
// @TODO: replace with proper journal-format parser/encoder
public final class TerminalPayloadEncoder {
    private TerminalPayloadEncoder() {}

    public static byte[] encode(
            SigningRequestBinding b, SigningTerminalResult r,
            String ic, java.time.Instant irt, java.time.Instant ct,
            SigningRequestFingerprintCodecPort fingerprintCodec) throws IOException {
        byte[] intentCommitment = null;
        if (ic != null) {
            FrameCommitment.requireCommitment(ic);
            intentCommitment = StrictAsciiFieldEncoder.encode(ic, "intent commitment");
        }
        DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
        DataBuffer buf = factory.allocateBuffer(
                FrameConstants.MAX_TERMINAL_PLAINTEXT_BYTES + 128);
        buf.write(ic == null ? FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION
                : FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION);
        if (intentCommitment != null) {
            TerminalPayloadFieldWriter.writeBounded(
                    buf, intentCommitment, FrameConstants.COMMITMENT_BYTES);
            TerminalPayloadFieldWriter.writeBounded(buf, InstantCodec.encodedInstant(irt),
                    Long.BYTES + Integer.BYTES);
            TerminalPayloadFieldWriter.writeBounded(buf, InstantCodec.encodedInstant(ct),
                    Long.BYTES + Integer.BYTES);
        }
        TerminalPayloadFieldWriter.writeBinding(buf, b, fingerprintCodec);
        TerminalPayloadFieldWriter.writeBounded(buf, ResultCodec.encode(r),
                FrameConstants.MAX_RESULT_PLAINTEXT_BYTES);

        byte[] pt = new byte[buf.readableByteCount()];
        buf.read(pt);
        if (pt.length > FrameConstants.MAX_TERMINAL_PLAINTEXT_BYTES)
            throw new IOException("Signing terminal payload exceeds plaintext bound");
        return pt;
    }
}
