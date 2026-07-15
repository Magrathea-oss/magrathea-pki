package com.magrathea.trustengine.kms.signing;

public record SigningFailureResult(SigningFailureCode code) implements SigningTerminalResult {
    public SigningFailureResult {
        if (code == null) {
            throw new NullPointerException("Signing failure code is required");
        }
    }

    @Override
    public SigningTerminalOutcome outcome() {
        return SigningTerminalOutcome.FAILURE;
    }
}
