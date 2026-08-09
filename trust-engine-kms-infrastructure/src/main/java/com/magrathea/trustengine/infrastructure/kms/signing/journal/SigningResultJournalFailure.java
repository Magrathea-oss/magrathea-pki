package com.magrathea.trustengine.infrastructure.kms.signing.journal;

/** Failure to establish the restricted local signing-result journal boundary. */
public final class SigningResultJournalFailure extends RuntimeException {
    SigningResultJournalFailure(String message) {
        super(message);
    }

    SigningResultJournalFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
