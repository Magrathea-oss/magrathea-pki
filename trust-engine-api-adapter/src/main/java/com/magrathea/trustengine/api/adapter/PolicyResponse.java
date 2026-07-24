package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyResult;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;
import java.util.List;
import java.util.Optional;
import org.springframework.hateoas.Link;

/**
 * Reactive REST response DTO for a deployment-policy evaluation result with HATEOAS links.
 *
 * <p>Traceability: UC-X509-DEPLOYMENT-POLICY.
 */
public record PolicyResponse(
        boolean admitted,
        String reason,
        Optional<String> policyId,
        Optional<String> schemaVersion,
        Optional<Integer> ruleCount,
        List<Link> links) {

    public static PolicyResponse fromResult(EvaluateDeploymentPolicyResult result, List<Link> links) {
        Optional<String> policyId = result.snapshot().map(s -> s.policyId().value());
        Optional<String> schemaVersion = result.snapshot().map(
                s -> s.schemaVersion().value());
        Optional<Integer> ruleCount = result.snapshot().map(s -> s.rules().size());
        Optional<String> reason = result.evaluationResult()
                .map(EvaluationResult::reason)
                .or(() -> result.admissionFailure()
                        .map(f -> "Admission rejected: " + f.code() + " on field " + f.fieldName()));

        return new PolicyResponse(
                result.evaluationResult().map(EvaluationResult::admitted).orElse(false),
                reason.orElse("Unknown"),
                policyId,
                schemaVersion,
                ruleCount,
                List.copyOf(links));
    }
}
