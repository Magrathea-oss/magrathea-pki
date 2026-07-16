package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyDenialEventException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_DENIAL_EVENT";
    private static final String MESSAGE =
            "PolicyDenialEvent requires non-null fields, a nonblank caller identity of at "
                    + "most 512 UTF-8 bytes, and 0 through 64 unique non-null denying rule IDs";

    InvalidPolicyDenialEventException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
