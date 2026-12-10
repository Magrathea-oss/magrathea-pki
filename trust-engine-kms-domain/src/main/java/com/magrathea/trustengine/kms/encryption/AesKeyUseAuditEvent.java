package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyOperation;

import java.time.Instant;

public record AesKeyUseAuditEvent(
        KeyHandle keyHandle,
        String callerIdentity,
        PolicyOperation policyOperation,
        KmsEncryptionScheme encryptionScheme,
        Instant timestamp) {
    public AesKeyUseAuditEvent {
        if (keyHandle == null
                || callerIdentity == null
                || callerIdentity.isBlank()
                || (policyOperation != PolicyOperation.ENCRYPT
                        && policyOperation != PolicyOperation.DECRYPT)
                || encryptionScheme != KmsEncryptionScheme.AES_256_GCM
                || timestamp == null) {
            throw new InvalidAesKeyUseAuditEventException();
        }
    }

    public AesKeyUseAuditEventType type() {
        return policyOperation == PolicyOperation.ENCRYPT
                ? AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT
                : AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT;
    }

    public AesKeyUseAuditOutcome outcome() {
        return AesKeyUseAuditOutcome.SUCCESS;
    }
}
