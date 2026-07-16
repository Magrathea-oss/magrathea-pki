package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyEvaluationIdException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_EVALUATION_ID";
    private static final String MESSAGE =
            "PolicyEvaluationId must be a canonical 16-byte unpadded base64url token";

    InvalidPolicyEvaluationIdException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
