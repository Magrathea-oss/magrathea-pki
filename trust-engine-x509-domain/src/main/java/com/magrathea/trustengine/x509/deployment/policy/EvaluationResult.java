package com.magrathea.trustengine.x509.deployment.policy;

public record EvaluationResult(boolean admitted, String reason) {

    public EvaluationResult {
        if (reason == null) {
            throw new IllegalArgumentException("EvaluationResult reason must not be null");
        }
    }
}
