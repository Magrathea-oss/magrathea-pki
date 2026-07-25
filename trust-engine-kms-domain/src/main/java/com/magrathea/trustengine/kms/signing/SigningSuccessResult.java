package com.magrathea.trustengine.kms.signing;

import java.util.Arrays;

public record SigningSuccessResult(byte[] derSignature) implements SigningTerminalResult {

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
        return this == candidate
                || candidate instanceof SigningSuccessResult other
                && Arrays.equals(derSignature, other.derSignature);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(derSignature);
    }

    @Override
    public SigningTerminalOutcome outcome() {
        return SigningTerminalOutcome.SUCCESS;
    }
}
