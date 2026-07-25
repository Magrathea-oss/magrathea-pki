package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
/** Stable provider-neutral definite failure released only by the audited coordinator. */
public final class SigningProviderFailureException extends RuntimeException {
    public static final String REASON = "SIGNING_PROVIDER_FAILURE";

    private final SigningFailureResult failureResult;

    public SigningProviderFailureException() {
        super(REASON);
        this.failureResult = new SigningFailureResult(SigningFailureCode.SIGNING_PROVIDER_FAILURE);
    }

    public String reason() {
        return REASON;
    }

    public SigningFailureResult failureResult() {
        return failureResult;
    }
}
