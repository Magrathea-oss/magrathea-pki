package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyIdException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_ID";
    private static final String MESSAGE =
            "PolicyId must be a canonical 16-byte unpadded base64url token";

    InvalidPolicyIdException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
