package com.magrathea.trustengine.infrastructure.kms.signing.cipher;
import java.io.IOException;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Computes the request-binding HMAC tag for signing-result journal operations.
 */
public final class FrameBinding {
    private static final byte[] BINDING_DOMAIN =
            "MAG_MSRJ_REQUEST_BINDING_V1".getBytes(StandardCharsets.US_ASCII);

    private FrameBinding() {}

    public static byte[] requestBindingTag(SigningRequestBinding binding, byte[] key)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream canonicalBytes = new ByteArrayOutputStream();
        try (DataOutputStream canonical = new DataOutputStream(canonicalBytes)) {
            WireStreamHelper.writeCanonical(canonical, BINDING_DOMAIN);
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
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(canonicalBytes.toByteArray());
    }
}
