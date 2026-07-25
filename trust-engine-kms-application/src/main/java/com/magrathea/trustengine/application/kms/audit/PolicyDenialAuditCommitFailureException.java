package com.magrathea.trustengine.application.kms.audit;

/** Stable fail-closed result when policy-denial audit durability cannot be established. */
public final class PolicyDenialAuditCommitFailureException extends RuntimeException {
    private static final String CODE = "POLICY_DENIAL_AUDIT_COMMIT_FAILURE";

    public PolicyDenialAuditCommitFailureException() {
        super(CODE);
    }

    public String code() {
        return CODE;
    }
}
