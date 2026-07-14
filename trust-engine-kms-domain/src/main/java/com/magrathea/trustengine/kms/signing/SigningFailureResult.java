package com.magrathea.trustengine.kms.signing;

public record SigningFailureResult(SigningFailureCode code) {
    public SigningFailureResult {
        if (code == null) {
            throw new NullPointerException("Signing failure code is required");
        }
    }

    public SigningTerminalOutcome outcome() {
        return SigningTerminalOutcome.FAILURE;
    }
}
