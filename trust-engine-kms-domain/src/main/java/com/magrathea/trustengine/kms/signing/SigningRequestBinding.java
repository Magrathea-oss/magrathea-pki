package com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.charset.StandardCharsets;

public record SigningRequestBinding(
        SigningOperationId operationId,
        String callerIdentity,
        KeyHandle keyHandle,
        SigningOperationKind operationKind,
        SigningScheme signingScheme,
        SigningRequestFingerprint fingerprint) {
    private static final int MAX_CALLER_IDENTITY_BYTES = 512;

    public SigningRequestBinding {
        if (operationId == null
                || callerIdentity == null
                || callerIdentity.isBlank()
                || callerIdentity.getBytes(StandardCharsets.UTF_8).length > MAX_CALLER_IDENTITY_BYTES
                || keyHandle == null
                || operationKind == null
                || signingScheme == null
                || fingerprint == null) {
            throw new InvalidSigningRequestBindingException();
        }
    }

    public SigningRequestBindingRelation relationTo(SigningRequestBinding other) {
        if (other == null) {
            throw new InvalidSigningRequestBindingComparisonException();
        }
        if (!operationId.equals(other.operationId)) {
            return SigningRequestBindingRelation.DIFFERENT_OPERATION;
        }
        return equals(other)
                ? SigningRequestBindingRelation.EXACT_MATCH
                : SigningRequestBindingRelation.OPERATION_ID_CONFLICT;
    }
}
