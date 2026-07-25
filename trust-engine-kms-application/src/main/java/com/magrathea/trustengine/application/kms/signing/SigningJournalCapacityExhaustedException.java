package com.magrathea.trustengine.application.kms.signing;

/** Stable pre-provider refusal when terminal-result journal capacity cannot be reserved. */
public final class SigningJournalCapacityExhaustedException extends RuntimeException {
    public static final String REASON = "SIGNING_JOURNAL_CAPACITY_EXHAUSTED";

    public SigningJournalCapacityExhaustedException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
