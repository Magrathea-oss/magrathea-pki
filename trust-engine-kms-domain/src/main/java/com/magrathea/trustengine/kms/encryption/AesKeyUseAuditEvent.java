package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyOperation;

import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;

public record AesKeyUseAuditEvent(
        KeyHandle keyHandle,
        String callerIdentity,
        PolicyOperation policyOperation,
        KmsEncryptionScheme encryptionScheme,
        Instant timestamp) {
    private static final int MAXIMUM_CALLER_IDENTITY_BYTES = 512;

    public AesKeyUseAuditEvent {
        if (keyHandle == null
                || callerIdentity == null
                || callerIdentity.isBlank()
                || strictUtf8Length(callerIdentity) > MAXIMUM_CALLER_IDENTITY_BYTES
                || (policyOperation != PolicyOperation.ENCRYPT
                        && policyOperation != PolicyOperation.DECRYPT)
                || encryptionScheme != KmsEncryptionScheme.AES_256_GCM
                || timestamp == null) {
            throw new InvalidAesKeyUseAuditEventException();
        }
    }

    private static int strictUtf8Length(String callerIdentity) {
        try {
            return StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(callerIdentity))
                    .remaining();
        } catch (CharacterCodingException malformedIdentity) {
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
