package com.magrathea.trustengine.infrastructure.kms.signing.durability;

/** Failure to establish the restricted local signing-result journal boundary. */
public final class SigningResultJournalFailure extends RuntimeException {
    public SigningResultJournalFailure(String message) {
        super(message);
    }

    public SigningResultJournalFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
