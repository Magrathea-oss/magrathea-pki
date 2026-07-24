package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import java.util.Objects;
import java.util.Optional;

/**
 * Result of deployment-policy YAML admission.
 *
 * <p>Exactly one admitted or rejected state is represented.
 */
public record DeploymentPolicyAdmissionResult(
        Optional<DeploymentPolicySnapshot> snapshot,
        Optional<DeploymentPolicyAdmissionFailure> failure) {

    public DeploymentPolicyAdmissionResult {
        Objects.requireNonNull(snapshot, "snapshot must not be null");
        Objects.requireNonNull(failure, "failure must not be null");
        boolean admitted = snapshot.isPresent() && failure.isEmpty();
        boolean rejected = snapshot.isEmpty() && failure.isPresent();
        if (!admitted && !rejected) {
            throw new IllegalArgumentException(
                    "Admission must be exactly one admitted or rejected state");
        }
    }

    public static DeploymentPolicyAdmissionResult admitted(DeploymentPolicySnapshot snapshot) {
        return new DeploymentPolicyAdmissionResult(
                Optional.of(Objects.requireNonNull(snapshot, "snapshot must not be null")),
                Optional.empty());
    }

    public static DeploymentPolicyAdmissionResult rejected(DeploymentPolicyAdmissionFailure failure) {
        return new DeploymentPolicyAdmissionResult(
                Optional.empty(),
                Optional.of(Objects.requireNonNull(failure, "failure must not be null")));
    }
}
