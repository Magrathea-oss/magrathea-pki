package com.magrathea.trustengine.application.kms.signing;

/** Stable refusal when another local process or JVM thread owns the signing protocol lock. */
public final class SigningJournalLockUnavailableException extends RuntimeException {
    public static final String REASON = "SIGNING_JOURNAL_LOCK_UNAVAILABLE";

    public SigningJournalLockUnavailableException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
