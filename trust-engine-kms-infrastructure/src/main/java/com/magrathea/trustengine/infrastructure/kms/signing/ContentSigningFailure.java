package com.magrathea.trustengine.infrastructure.kms.signing;

/** Provider operation failure while producing a content signature. */
public final class ContentSigningFailure extends RuntimeException {
    public ContentSigningFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
