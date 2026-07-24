package com.magrathea.trustengine.application.x509.deployment.policy;

import java.util.Objects;

/**
 * Structured failure information from deployment-policy YAML admission.
 */
public record DeploymentPolicyAdmissionFailure(
        DeploymentPolicyAdmissionFailureCode code,
        String fieldName) {

    public DeploymentPolicyAdmissionFailure {
        Objects.requireNonNull(code, "code must not be null");
        Objects.requireNonNull(fieldName, "fieldName must not be null");
    }
}
