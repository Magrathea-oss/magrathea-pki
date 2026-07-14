package com.magrathea.trustengine.infrastructure.kms.key;

/** Provider operation failure while verifying a content signature. */
public final class ContentVerificationFailure extends RuntimeException {
    public ContentVerificationFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
