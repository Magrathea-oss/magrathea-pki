package com.magrathea.trustengine.infrastructure.kms.signing;

/** Provider operation failure while producing a signature over a validated digest. */
public final class PrehashedSigningFailure extends RuntimeException {
    public PrehashedSigningFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
