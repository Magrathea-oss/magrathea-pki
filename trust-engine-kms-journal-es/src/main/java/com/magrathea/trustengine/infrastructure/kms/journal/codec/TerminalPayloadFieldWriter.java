package com.magrathea.trustengine.infrastructure.kms.journal.codec;

import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.WireHelper;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import org.springframework.core.io.buffer.DataBuffer;
import java.io.IOException;

// @TODO: replace with proper journal-format parser/encoder
final class TerminalPayloadFieldWriter {
    private TerminalPayloadFieldWriter() {}

    static void writeBinding(
            DataBuffer output,
            SigningRequestBinding binding,
            SigningRequestFingerprintCodecPort fingerprintCodec) throws IOException {
        writeBounded(output, WireHelper.boundedUtf8(
                binding.callerIdentity(), FrameConstants.MAX_CALLER_IDENTITY_BYTES, "caller identity"),
                FrameConstants.MAX_CALLER_IDENTITY_BYTES);
        writeBounded(output, WireHelper.boundedUtf8(
                binding.keyHandle().token(), FrameConstants.MAX_KEY_HANDLE_BYTES, "KeyHandle"),
                FrameConstants.MAX_KEY_HANDLE_BYTES);
        writeBounded(output, StrictAsciiFieldEncoder.encode(
                binding.operationKind().wireToken(), "operation kind"),
                FrameConstants.MAX_OPERATION_KIND_BYTES);
        writeBounded(output, StrictAsciiFieldEncoder.encode(
                binding.signingScheme().wireToken(), "signing scheme"),
                FrameConstants.MAX_SIGNING_SCHEME_BYTES);
        writeBounded(output, fingerprintCodec.encode(binding.fingerprint()),
                FrameConstants.REQUEST_FINGERPRINT_BYTES);
    }

    static void writeBounded(DataBuffer output, byte[] value, int maximum)
            throws IOException {
        if (value.length > maximum || value.length > Short.MAX_VALUE)
            throw new IOException("Signing terminal field exceeds bound");
        output.write(java.nio.ByteBuffer.allocate(Short.BYTES)
                .putShort((short) value.length).array());
        output.write(value);
    }
}
