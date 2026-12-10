package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyNotUsableException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
/**
 * Orchestrates provider-neutral content-signature verification after domain-owned eligibility
 * checks.
 *
 * <p>Traceability: UC-KMS-VERIFY-CONTENT, REQ-KMS-SIGNING-002, and
 * REQ-KMS-SIGNING-004; {@code features/kms/key-signing.feature}; ARC42 requirements
 * appendix, UC-KMS-VERIFY-CONTENT.</p>
 */
public final class VerifyContentUseCase {
    private final RecoverableKeyCustodyPort keyMetadataPort;
    private final ContentVerificationProviderPort verificationProviderPort;

    public VerifyContentUseCase(
            RecoverableKeyCustodyPort keyMetadataPort,
            ContentVerificationProviderPort verificationProviderPort) {
        this.keyMetadataPort = Objects.requireNonNull(keyMetadataPort, "keyMetadataPort");
        this.verificationProviderPort =
                Objects.requireNonNull(verificationProviderPort, "verificationProviderPort");
    }

    public ContentVerificationResult verifyContent(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content,
            byte[] signature) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(content, "content");
        Objects.requireNonNull(signature, "signature");

        KeyMetadata metadata = keyMetadataPort.recoverCommitted(keyHandle).metadata();
        if (!metadata.state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(keyHandle, metadata.state());
        }
        if (!metadata.permitsContentSigning()) {
            throw new KeyUsageDeniedException(keyHandle, KmsKeyUsage.SIGN);
        }

        algorithm.requireCompatibleKey(metadata.algorithm());
        return verificationProviderPort.verifyContent(
                keyHandle, algorithm, content.clone(), signature.clone());
    }
}
