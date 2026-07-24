package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import java.util.Optional;

/**
 * Admits a deployment-policy YAML candidate and produces an immutable
 * {@link DeploymentPolicySnapshot} or a structured rejection.
 *
 * <p>Traceability: UC-X509-DEPLOYMENT-POLICY; feature
 * {@code features/x509/deployment-policy-snapshots.feature}; ARC42 requirements appendix,
 * REQ-X509-DEPLOYMENT-POLICY-001.
 */
@FunctionalInterface
public interface DeploymentPolicyYamlAdmissionPort {

    DeploymentPolicyAdmissionResult admit(byte[] retainedYamlBytes);
}
