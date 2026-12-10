package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.Arrays;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
/**
 * Orchestrates provider-neutral content signing after domain-owned eligibility checks.
 *
 * <p>Traceability: UC-KMS-SIGN, REQ-KMS-SIGNING-001, REQ-KMS-SIGNING-003, and
 * REQ-KMS-SIGNING-005;
 * {@code features/kms/key-signing.feature}; ARC42 requirements appendix,
 * UC-KMS-SIGN.</p>
 */
public final class SignContentUseCase {
    private final RecoverableKeyCustodyPort keyMetadataPort;
    private final ContentSigningProviderPort signingProviderPort;

    public SignContentUseCase(
            RecoverableKeyCustodyPort keyMetadataPort,
            ContentSigningProviderPort signingProviderPort) {
        this.keyMetadataPort = Objects.requireNonNull(keyMetadataPort, "keyMetadataPort");
        this.signingProviderPort = Objects.requireNonNull(signingProviderPort, "signingProviderPort");
    }

    public byte[] signContent(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        return sign(keyHandle, algorithm, content, null);
    }

    public byte[] signBoundContent(KeyHandle keyHandle, ContentSigningAlgorithm algorithm, byte[] content,
            byte[] expectedPublicKeyInfo) {
        return sign(keyHandle, algorithm, content, Objects.requireNonNull(expectedPublicKeyInfo, "expectedPublicKeyInfo"));
    }

    private byte[] sign(KeyHandle keyHandle, ContentSigningAlgorithm algorithm, byte[] content,
            byte[] expectedPublicKeyInfo) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(content, "content");

        var recovered = keyMetadataPort.recoverCommitted(keyHandle);
        KeyMetadata metadata = recovered.metadata();
        if (!metadata.state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(keyHandle, metadata.state());
        }
        if (!metadata.permitsContentSigning()) {
            throw new KeyUsageDeniedException(keyHandle, KmsKeyUsage.SIGN);
        }

        algorithm.requireCompatibleKey(metadata.algorithm());
        if (expectedPublicKeyInfo != null && !Arrays.equals(expectedPublicKeyInfo, recovered.subjectPublicKeyInfo())) {
            throw new ContentProfileException(ContentProfileException.Reason.INCOMPATIBLE_KEY);
        }
        return signingProviderPort.signContent(keyHandle, algorithm, content.clone());
    }
}
