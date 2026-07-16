package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyEffectException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_EFFECT";
    private static final String MESSAGE = "PolicyEffect wire token must be exactly ALLOW or DENY";

    InvalidPolicyEffectException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
