package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.util.Objects;
/**
 * Orders admitted provider entry, terminal encryption-use audit, and opaque response release.
 *
 * <p>This use case carries no plaintext, ciphertext, envelope, tag, or provider result and makes no
 * cryptographic implementation claim.</p>
 *
 * <p>Traceability: UC-KMS-NONCE-ALLOCATION, REQ-KMS-ENCRYPTION-005; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class CompleteAesEncryptionAdmissionUseCase {
    private final PolicyEnforcedAesOperationAdmissionUseCase admission;
    private final EncryptionTerminalAuditPort audit;
    private final EncryptionResponseReleasePort response;

    public CompleteAesEncryptionAdmissionUseCase(
            PolicyEnforcedAesOperationAdmissionUseCase admission,
            EncryptionTerminalAuditPort audit,
            EncryptionResponseReleasePort response) {
        this.admission = Objects.requireNonNull(admission, "admission");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.response = Objects.requireNonNull(response, "response");
    }

    public void execute(
            String callerIdentity,
            PolicyEvaluationId evaluationId,
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme) {
        admission.admitEncrypt(callerIdentity, evaluationId, keyHandle, encryptionScheme);
        try {
            audit.commitSuccessfulEncrypt(callerIdentity, keyHandle, encryptionScheme);
        } catch (RuntimeException failure) {
            throw new EncryptionAuditCommitFailureException(failure);
        }
        response.release(keyHandle);
    }
}
