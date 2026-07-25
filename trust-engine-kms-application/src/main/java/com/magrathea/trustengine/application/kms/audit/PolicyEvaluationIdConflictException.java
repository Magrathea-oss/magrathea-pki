package com.magrathea.trustengine.application.kms.audit;

/** Stable rejection for different canonical events that reuse one PolicyEvaluationId. */
public final class PolicyEvaluationIdConflictException extends RuntimeException {
    private static final String CODE = "POLICY_EVALUATION_ID_CONFLICT";

    public PolicyEvaluationIdConflictException() {
        super(CODE);
    }

    public String code() {
        return CODE;
    }
}
