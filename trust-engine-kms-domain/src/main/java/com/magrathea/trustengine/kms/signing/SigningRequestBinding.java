package com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.text.UnicodeText;

public record SigningRequestBinding(
        SigningOperationId operationId,
        String callerIdentity,
        KeyHandle keyHandle,
        SigningOperationKind operationKind,
        SigningScheme signingScheme,
        SigningRequestFingerprint fingerprint) {
    public SigningRequestBinding {
        validateIdentity(operationId, callerIdentity, keyHandle, operationKind, signingScheme);
        if (fingerprint == null) {
            throw new InvalidSigningRequestBindingException();
        }
    }

    /** Validates identity components before infrastructure computes a request fingerprint. */
    public static void validateIdentity(
            SigningOperationId operationId,
            String callerIdentity,
            KeyHandle keyHandle,
            SigningOperationKind operationKind,
            SigningScheme signingScheme) {
        if (operationId == null
                || callerIdentity == null
                || callerIdentity.isBlank()
                || !UnicodeText.isWellFormed(callerIdentity)
                || keyHandle == null
                || operationKind == null
                || signingScheme == null) {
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
