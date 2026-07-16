package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyRuleIdException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_RULE_ID";
    private static final String MESSAGE =
            "PolicyRuleId must be a canonical 16-byte unpadded base64url token";

    InvalidPolicyRuleIdException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
