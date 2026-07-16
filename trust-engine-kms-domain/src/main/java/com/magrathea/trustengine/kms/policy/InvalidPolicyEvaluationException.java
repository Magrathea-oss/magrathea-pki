package com.magrathea.trustengine.kms.policy;

public final class InvalidPolicyEvaluationException extends IllegalArgumentException {
    private static final String MESSAGE =
            "Policy evaluation requires a non-null snapshot and operation";

    InvalidPolicyEvaluationException() {
        super(MESSAGE);
    }
}
