package com.magrathea.trustengine.kms.signing;

public record SigningUncertainResult() implements SigningTerminalResult {
    @Override
    public SigningTerminalOutcome outcome() {
        return SigningTerminalOutcome.OUTCOME_UNCERTAIN;
    }

    public String code() {
        return "SIGNING_OUTCOME_UNCERTAIN";
    }
}
