package com.magrathea.trustengine.kms.signing;

public sealed interface SigningTerminalResult
        permits SigningSuccessPayload, SigningFailureResult, SigningUncertainResult {
    SigningTerminalOutcome outcome();
}
