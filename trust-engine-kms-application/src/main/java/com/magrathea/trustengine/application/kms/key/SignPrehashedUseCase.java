package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.Sha256PrehashedDigest;
import java.util.Objects;

/**
 * Validates explicitly labelled prehashed input before any signing-provider delegation.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-SIGNING-007;
 * {@code features/kms/key-signing.feature}; ARC42 requirements appendix,
 * UC-KMS-SIGN.</p>
 */
public final class SignPrehashedUseCase {
    private final PrehashedSigningProviderPort signingProviderPort;

    public SignPrehashedUseCase(PrehashedSigningProviderPort signingProviderPort) {
        this.signingProviderPort = Objects.requireNonNull(signingProviderPort, "signingProviderPort");
    }

    public byte[] signPrehashed(
            KeyHandle keyHandle,
            ContentSigningAlgorithm signingAlgorithm,
            PrehashedDigestAlgorithm digestAlgorithm,
            byte[] digestBytes) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(signingAlgorithm, "signingAlgorithm");
        Objects.requireNonNull(digestAlgorithm, "digestAlgorithm");
        Objects.requireNonNull(digestBytes, "digestBytes");

        Sha256PrehashedDigest validatedDigest = switch (digestAlgorithm) {
            case SHA_256 -> new Sha256PrehashedDigest(digestBytes);
        };
        return signingProviderPort.signPrehashed(keyHandle, signingAlgorithm, validatedDigest);
    }
}
