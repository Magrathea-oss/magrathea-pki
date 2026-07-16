package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicySnapshotException extends IllegalArgumentException {
    private static final String CODE = "KEY_POLICY_SNAPSHOT_INVALID";
    private static final String MESSAGE =
            "PolicySnapshot requires a policyId, version, and 1 through 64 unique non-null rules";

    InvalidPolicySnapshotException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
