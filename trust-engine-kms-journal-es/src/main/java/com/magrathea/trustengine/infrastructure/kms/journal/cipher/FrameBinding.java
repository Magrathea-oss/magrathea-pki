package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.nio.charset.StandardCharsets;

/**
 * Computes the request-binding HMAC tag using {@code DataBuffer} for canonical encoding.
 */
public final class FrameBinding {
    private FrameBinding() {}

    public static byte[] requestBindingTag(
            SigningRequestBinding binding,
            byte[] key,
            SigningRequestFingerprintCodecPort fingerprintCodec)
            throws GeneralSecurityException, IOException {
        DataBuffer canonical = new DefaultDataBufferFactory().allocateBuffer(512);
        try {
            WireStreamHelper.writeCanonical(canonical, FrameConstants.bindingDomain());
            WireStreamHelper.writeCanonical(canonical,
                    binding.operationId().token().getBytes(StandardCharsets.US_ASCII));
            WireStreamHelper.writeCanonical(canonical,
                    WireHelper.boundedUtf8(
                            binding.callerIdentity(),
                            FrameConstants.MAX_CALLER_IDENTITY_BYTES,
                            "caller identity"));
            WireStreamHelper.writeCanonical(canonical,
                    WireHelper.boundedUtf8(
                            binding.keyHandle().token(),
                            FrameConstants.MAX_KEY_HANDLE_BYTES,
                            "KeyHandle"));
            WireStreamHelper.writeCanonical(canonical,
                    binding.operationKind().wireToken().getBytes(StandardCharsets.US_ASCII));
            WireStreamHelper.writeCanonical(canonical,
                    binding.signingScheme().wireToken().getBytes(StandardCharsets.US_ASCII));
            WireStreamHelper.writeCanonical(
                    canonical, fingerprintCodec.encode(binding.fingerprint()));

            byte[] canonicalBytes = new byte[canonical.readableByteCount()];
            canonical.read(canonicalBytes);

            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(canonicalBytes);
        } finally {
            // DataBuffer in Spring 7.x does not have release(); no-op
        }
    }
}
