package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintPort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Calculates the established request-binding HMAC using JCA. */
public final class JcaSigningRequestFingerprintAdapter implements SigningRequestFingerprintPort {
    private static final byte[] PROFILE_DOMAIN =
            "MAG_AUDITED_SIGN_CONTENT_PROFILE_V1".getBytes(StandardCharsets.US_ASCII);
    private final CanonicalSigningRequestInputEncoder encoder =
            new CanonicalSigningRequestInputEncoder();

    @Override
    public SigningRequestFingerprint calculate(
            SigningOperationId operationId, String callerIdentity, KeyHandle keyHandle,
            KmsKeyAlgorithm algorithm, SigningOperationKind operationKind,
            SigningScheme signingScheme, byte[] content, byte[] requestBindingKey) {
        try {
            byte[] canonicalInput = encoder.encode(
                    operationId, callerIdentity, keyHandle, algorithm,
                    operationKind, signingScheme, content);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(requestBindingKey, "HmacSHA256"));
            return new FixedWidthSigningRequestFingerprintCodecAdapter()
                    .decode(mac.doFinal(canonicalInput));
        } catch (GeneralSecurityException | IOException failure) {
            throw new IllegalStateException(
                    "Cannot compute audited signing request fingerprint", failure);
        }
    }

    @Override
    public SigningRequestFingerprint calculateProfiled(
            SigningOperationId operationId, String callerIdentity, KeyHandle keyHandle,
            KmsKeyAlgorithm algorithm, SigningOperationKind operationKind, SigningScheme signingScheme,
            byte[] content, byte[] requestBindingKey, String profileRevision) {
        byte[] scopedKey = profileBindingKey(requestBindingKey, profileRevision);
        try {
            return calculate(operationId, callerIdentity, keyHandle, algorithm, operationKind, signingScheme, content,
                    scopedKey);
        } finally {
            Arrays.fill(scopedKey, (byte) 0);
        }
    }

    private static byte[] profileBindingKey(byte[] bindingKey, String revision) {
        if (revision == null || !revision.matches("sha256:[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid audited content profile revision");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(bindingKey, "HmacSHA256"));
            mac.update(PROFILE_DOMAIN);
            return mac.doFinal(revision.getBytes(StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Cannot compute the profile-scoped request binding", failure);
        }
    }
}
