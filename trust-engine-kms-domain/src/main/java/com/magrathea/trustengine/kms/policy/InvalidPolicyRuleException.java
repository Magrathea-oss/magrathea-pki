package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyRuleException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_RULE";
    private static final String MESSAGE = "PolicyRule components must not be null";

    InvalidPolicyRuleException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
