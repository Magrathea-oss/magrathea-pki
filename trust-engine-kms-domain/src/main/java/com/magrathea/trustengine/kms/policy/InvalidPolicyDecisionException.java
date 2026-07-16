package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyDecisionException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_DECISION";
    private static final String MESSAGE =
            "PolicyDecision requires a non-null effect and 0 through 64 unique non-null "
                    + "denying rule IDs; ALLOW requires no denying rule IDs";

    InvalidPolicyDecisionException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
