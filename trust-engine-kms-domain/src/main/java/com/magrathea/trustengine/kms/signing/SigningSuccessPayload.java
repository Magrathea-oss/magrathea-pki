package com.magrathea.trustengine.kms.signing;

/**
 * Semantic success variant for an audited signing result. The exact signature payload belongs to
 * the application boundary and is not retained in the domain model.
 */
public non-sealed interface SigningSuccessPayload extends SigningTerminalResult {
    @Override
    default SigningTerminalOutcome outcome() {
        return SigningTerminalOutcome.SUCCESS;
    }
}
