package com.magrathea.trustengine.infrastructure.kms.signing;

/** Provider operation failure while verifying a content signature. */
public final class ContentVerificationFailure extends RuntimeException {
    public ContentVerificationFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
