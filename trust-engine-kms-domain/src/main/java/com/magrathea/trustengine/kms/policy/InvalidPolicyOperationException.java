package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyOperationException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_OPERATION";
    private static final String MESSAGE =
            "PolicyOperation wire token must be exactly SIGN_CONTENT, SIGN_PREHASHED, ENCRYPT, or DECRYPT";

    InvalidPolicyOperationException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
