package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningSuccessPayload;
import java.util.Arrays;

/** Application-owned exact signature result returned by the signing provider. */
public record SigningSuccessResult(byte[] derSignature) implements SigningSuccessPayload {
    public SigningSuccessResult {
        if (derSignature == null) {
            throw new InvalidSigningProviderResultException();
        }
        derSignature = derSignature.clone();
    }

    @Override
    public byte[] derSignature() {
        return derSignature.clone();
    }

    @Override
    public boolean equals(Object candidate) {
        return this == candidate || candidate instanceof SigningSuccessResult other
                && Arrays.equals(derSignature, other.derSignature);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(derSignature);
    }
}
