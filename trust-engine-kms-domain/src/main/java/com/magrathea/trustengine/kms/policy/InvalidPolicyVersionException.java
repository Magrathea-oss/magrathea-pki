package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyVersionException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_VERSION";
    private static final String MESSAGE =
            "PolicyVersion must be in the range 1 through 9223372036854775807 "
                    + "with a canonical unsigned decimal wire token";

    InvalidPolicyVersionException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
