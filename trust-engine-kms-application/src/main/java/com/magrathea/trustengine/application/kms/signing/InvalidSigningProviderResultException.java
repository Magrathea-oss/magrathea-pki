package com.magrathea.trustengine.application.kms.signing;

public final class InvalidSigningProviderResultException extends IllegalArgumentException {
    private static final String CODE = "SIGNING_PROVIDER_INVALID_RESULT";
    private static final String MESSAGE =
            "Signing provider returned an invalid EC P-256 DER ECDSA-Sig-Value";

    InvalidSigningProviderResultException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
