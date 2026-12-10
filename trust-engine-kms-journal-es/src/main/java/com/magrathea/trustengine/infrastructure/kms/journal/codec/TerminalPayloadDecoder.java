package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameCommitment;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.InstantCodec;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.JournalDecodedTerminal;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.WireHelper;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import java.io.IOException;

/**
 * Decodes terminal payloads using {@code DataBuffer}.
 */
// @TODO: replace with proper journal-format parser/encoder
public final class TerminalPayloadDecoder {
    private TerminalPayloadDecoder() {}

    public static JournalDecodedTerminal decode(
            SigningOperationId oid,
            byte[] pt,
            SigningRequestFingerprintCodecPort fingerprintCodec) throws IOException {
        try {
            DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
            DataBuffer in = factory.allocateBuffer(pt.length + 64);
            in.write(pt);
            byte ver = in.read();
            if (ver != FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION
                    && ver != FrameConstants.LINKED_TERMINAL_PAYLOAD_VERSION
                    && ver != FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION)
                throw new IOException("Unsupported terminal payload version");
            boolean linked = ver == FrameConstants.LINKED_TERMINAL_PAYLOAD_VERSION
                    || ver == FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION;
            String ic = linked ? StrictAsciiFieldDecoder.decodeBounded(
                    WireHelper.readBounded(in, FrameConstants.COMMITMENT_BYTES),
                    FrameConstants.COMMITMENT_BYTES, "intent commitment") : null;
            if (ic != null) FrameCommitment.requireCommitment(ic);
            java.time.Instant irt = ver == FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION
                    ? InstantCodec.readInstant(in) : null;
            java.time.Instant ct = ver == FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION
                    ? InstantCodec.readInstant(in) : null;
            String callerId = WireHelper.readBoundedUtf8(
                    in, FrameConstants.MAX_CALLER_IDENTITY_BYTES);
            String keyHandleToken = WireHelper.readBoundedUtf8(
                    in, FrameConstants.MAX_KEY_HANDLE_BYTES);
            if (keyHandleToken.isEmpty()) {
                throw new IOException("Terminal payload KeyHandle is empty");
            }
            KeyHandle kh = new KeyHandle(keyHandleToken);
            SigningOperationKind ok = SigningOperationKind.findByWireToken(
                    StrictAsciiFieldDecoder.decodeBounded(
                            WireHelper.readBounded(in, FrameConstants.MAX_OPERATION_KIND_BYTES),
                            FrameConstants.MAX_OPERATION_KIND_BYTES, "operation kind"))
                    .orElseThrow(() -> new IOException("Unknown operation kind"));
            SigningScheme ss = SigningScheme.findByWireToken(
                    StrictAsciiFieldDecoder.decodeBounded(
                            WireHelper.readBounded(in, FrameConstants.MAX_SIGNING_SCHEME_BYTES),
                            FrameConstants.MAX_SIGNING_SCHEME_BYTES, "signing scheme"))
                    .orElseThrow(() -> new IOException("Unknown signing scheme"));
            SigningRequestFingerprint fp = fingerprintCodec.decode(
                    WireHelper.readBounded(in, FrameConstants.REQUEST_FINGERPRINT_BYTES));
            SigningTerminalResult result = ResultCodec.decode(
                    WireHelper.readBounded(in, FrameConstants.MAX_RESULT_PLAINTEXT_BYTES));
            if (in.readableByteCount() > 0)
                throw new IOException("Terminal payload has trailing data");
            return new JournalDecodedTerminal(
                    new SigningRequestBinding(oid, callerId, kh, ok, ss, fp),
                    result, ic, irt, ct);
        } catch (java.nio.BufferUnderflowException | IllegalArgumentException failure) {
            throw new IOException("Malformed terminal payload", failure);
        }
    }
}
