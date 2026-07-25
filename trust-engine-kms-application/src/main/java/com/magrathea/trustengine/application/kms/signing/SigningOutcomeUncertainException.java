package com.magrathea.trustengine.application.kms.signing;

/** Stable provider-neutral outcome released after durable uncertainty result and audit evidence. */
public final class SigningOutcomeUncertainException extends RuntimeException {
    public static final String REASON = "SIGNING_OUTCOME_UNCERTAIN";

    public SigningOutcomeUncertainException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
