package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;
import java.util.Objects;
import reactor.core.publisher.Mono;

/**
 * Orchestrates deployment-policy YAML admission and evaluation at an explicit instant.
 *
 * <p>Admits the YAML candidate via the admission port, then evaluates the admitted snapshot
 * via the evaluation port, and stores the snapshot via an application-owned repository port.
 *
 * <p>Traceability: UC-X509-DEPLOYMENT-POLICY; feature
 * {@code features/x509/deployment-policy-snapshots.feature}; ARC42 requirements appendix,
 * REQ-X509-DEPLOYMENT-POLICY-001, REQ-X509-DEPLOYMENT-POLICY-005.
 */
public final class EvaluateDeploymentPolicyUseCase {
    private final DeploymentPolicyYamlAdmissionPort admissionPort;
    private final DeploymentPolicyEvaluationPort evaluationPort;
    private final DeploymentPolicySnapshotRepositoryPort repository;

    public EvaluateDeploymentPolicyUseCase(
            DeploymentPolicyYamlAdmissionPort admissionPort,
            DeploymentPolicyEvaluationPort evaluationPort,
            DeploymentPolicySnapshotRepositoryPort repository) {
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort must not be null");
        this.evaluationPort = Objects.requireNonNull(evaluationPort, "evaluationPort must not be null");
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

    /**
     * Evaluate a deployment-policy YAML candidate at an explicit instant.
     *
     * @param command the evaluation command containing YAML bytes, profile ID, and instant
     * @return the evaluation result with admitted snapshot or admission failure
     */
    public Mono<EvaluateDeploymentPolicyResult> evaluate(EvaluateDeploymentPolicyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return Mono.defer(() -> {
            DeploymentPolicyAdmissionResult admissionResult =
                    admissionPort.admit(command.policyYamlBytes());
            if (admissionResult.failure().isPresent()) {
                return Mono.just(EvaluateDeploymentPolicyResult.rejected(
                        admissionResult.failure().get()));
            }

            DeploymentPolicySnapshot snapshot = admissionResult.snapshot().orElseThrow();
            EvaluationResult evaluationResult = evaluationPort.evaluate(
                    snapshot,
                    command.profileId(),
                    command.evaluationInstant());
            return repository.store(snapshot)
                    .map(stored -> EvaluateDeploymentPolicyResult.evaluated(
                            stored, evaluationResult));
        });
    }
}
