package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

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

    public static byte[] requestBindingTag(SigningRequestBinding binding, byte[] key)
            throws GeneralSecurityException, IOException {
        DataBuffer canonical = new DefaultDataBufferFactory().allocateBuffer(512);
        try {
            WireStreamHelper.writeCanonical(canonical, FrameConstants.BINDING_DOMAIN);
            WireStreamHelper.writeCanonical(canonical,
                    binding.operationId().token().getBytes(StandardCharsets.US_ASCII));
            WireStreamHelper.writeCanonical(canonical,
                    binding.callerIdentity().getBytes(StandardCharsets.UTF_8));
            WireStreamHelper.writeCanonical(canonical,
                    binding.keyHandle().token().getBytes(StandardCharsets.UTF_8));
            WireStreamHelper.writeCanonical(canonical,
                    binding.operationKind().wireToken().getBytes(StandardCharsets.US_ASCII));
            WireStreamHelper.writeCanonical(canonical,
                    binding.signingScheme().wireToken().getBytes(StandardCharsets.US_ASCII));
            WireStreamHelper.writeCanonical(canonical, binding.fingerprint().bytes());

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
