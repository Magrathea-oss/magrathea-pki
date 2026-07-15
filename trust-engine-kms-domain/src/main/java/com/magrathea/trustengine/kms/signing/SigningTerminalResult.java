package com.magrathea.trustengine.kms.signing;

public sealed interface SigningTerminalResult
        permits SigningSuccessResult, SigningFailureResult, SigningUncertainResult {
    SigningTerminalOutcome outcome();
}
