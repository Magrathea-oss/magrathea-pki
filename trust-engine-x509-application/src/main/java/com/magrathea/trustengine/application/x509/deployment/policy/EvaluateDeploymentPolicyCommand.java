package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;
import java.util.Objects;

/**
 * Command to evaluate a deployment-policy YAML candidate at an explicit instant.
 *
 * <p>Traceability: UC-X509-DEPLOYMENT-POLICY; feature
 * {@code features/x509/deployment-policy-snapshots.feature}; ARC42 requirements appendix,
 * REQ-X509-DEPLOYMENT-POLICY-005.
 */
public record EvaluateDeploymentPolicyCommand(
        byte[] policyYamlBytes,
        CertificateProfileId profileId,
        Instant evaluationInstant) {

    public EvaluateDeploymentPolicyCommand {
        Objects.requireNonNull(policyYamlBytes, "policyYamlBytes must not be null");
        Objects.requireNonNull(profileId, "profileId must not be null");
        Objects.requireNonNull(evaluationInstant, "evaluationInstant must not be null");
        if (policyYamlBytes.length == 0) {
            throw new IllegalArgumentException("policyYamlBytes must not be empty");
        }
    }
}
