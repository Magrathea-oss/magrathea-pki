package com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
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
                || utf8Length(callerIdentity) > MAX_CALLER_IDENTITY_BYTES
                || keyHandle == null
                || operationKind == null
                || signingScheme == null
                || fingerprint == null) {
            throw new InvalidSigningRequestBindingException();
        }
    }

    private static int utf8Length(String value) {
        try {
            return StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value))
                    .remaining();
        } catch (CharacterCodingException malformedValue) {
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
