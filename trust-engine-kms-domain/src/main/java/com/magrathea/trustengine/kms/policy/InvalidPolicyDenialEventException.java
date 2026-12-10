package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyDenialEventException extends IllegalArgumentException {
    private static final String CODE = "INVALID_POLICY_DENIAL_EVENT";
    private static final String MESSAGE =
            "PolicyDenialEvent requires non-null fields, a nonblank caller identity, and "
                    + "0 through 64 unique non-null denying rule IDs";

    InvalidPolicyDenialEventException() {
        super(MESSAGE);
    }

    /** Creates the typed event error for an inadmissible caller identity. */
    public static InvalidPolicyDenialEventException invalidCallerIdentity() {
        return new InvalidPolicyDenialEventException();
    }

    public String code() {
        return CODE;
    }
}
