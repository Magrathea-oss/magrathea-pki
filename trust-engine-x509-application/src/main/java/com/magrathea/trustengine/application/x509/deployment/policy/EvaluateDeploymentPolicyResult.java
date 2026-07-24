package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;
import java.util.Objects;
import java.util.Optional;

/**
 * Result of the evaluate-deployment-policy use case.
 *
 * <p>Contains the admitted snapshot and evaluation result, or a structured admission failure.
 */
public record EvaluateDeploymentPolicyResult(
        Optional<DeploymentPolicySnapshot> snapshot,
        Optional<EvaluationResult> evaluationResult,
        Optional<DeploymentPolicyAdmissionFailure> admissionFailure) {

    public EvaluateDeploymentPolicyResult {
        Objects.requireNonNull(snapshot, "snapshot must not be null");
        Objects.requireNonNull(evaluationResult, "evaluationResult must not be null");
        Objects.requireNonNull(admissionFailure, "admissionFailure must not be null");
        boolean admitted = snapshot.isPresent() && evaluationResult.isPresent() && admissionFailure.isEmpty();
        boolean rejected = snapshot.isEmpty() && evaluationResult.isEmpty() && admissionFailure.isPresent();
        if (!admitted && !rejected) {
            throw new IllegalArgumentException(
                    "EvaluateDeploymentPolicyResult must be exactly one admitted/evaluated or rejected state");
        }
    }

    public static EvaluateDeploymentPolicyResult evaluated(
            DeploymentPolicySnapshot snapshot,
            EvaluationResult evaluationResult) {
        return new EvaluateDeploymentPolicyResult(
                Optional.of(Objects.requireNonNull(snapshot, "snapshot must not be null")),
                Optional.of(Objects.requireNonNull(evaluationResult, "evaluationResult must not be null")),
                Optional.empty());
    }

    public static EvaluateDeploymentPolicyResult rejected(DeploymentPolicyAdmissionFailure failure) {
        return new EvaluateDeploymentPolicyResult(
                Optional.empty(),
                Optional.empty(),
                Optional.of(Objects.requireNonNull(failure, "failure must not be null")));
    }
}
