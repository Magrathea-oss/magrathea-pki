package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
/**
 * Validates explicitly labelled prehashed input before any signing-provider delegation.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-SIGNING-006, and REQ-KMS-SIGNING-007;
 * {@code features/kms/key-signing.feature}; ARC42 requirements appendix,
 * UC-KMS-SIGN.</p>
 */
public final class SignPrehashedUseCase {
    private final RecoverableKeyCustodyPort keyMetadataPort;
    private final PrehashedSigningProviderPort signingProviderPort;

    public SignPrehashedUseCase(
            RecoverableKeyCustodyPort keyMetadataPort,
            PrehashedSigningProviderPort signingProviderPort) {
        this.keyMetadataPort = Objects.requireNonNull(keyMetadataPort, "keyMetadataPort");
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

        KeyMetadata metadata = keyMetadataPort.recoverCommitted(keyHandle).metadata();
        if (!metadata.state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(keyHandle, metadata.state());
        }
        if (!metadata.permitsContentSigning()) {
            throw new KeyUsageDeniedException(keyHandle, KmsKeyUsage.SIGN);
        }

        signingAlgorithm.requireCompatibleKey(metadata.algorithm());
        return signingProviderPort.signPrehashed(keyHandle, signingAlgorithm, validatedDigest);
    }
}
