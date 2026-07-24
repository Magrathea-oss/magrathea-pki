package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;

/**
 * Port interface for deployment-policy evaluation.
 *
 * <p>Wraps the domain {@code PolicyEvaluator} with explicit evaluation-instant binding.
 */
@FunctionalInterface
public interface DeploymentPolicyEvaluationPort {

    /**
     * Evaluate a deployment-policy snapshot at the caller-supplied explicit instant.
     *
     * @param snapshot       the immutable admitted policy snapshot
     * @param profileId      the CertificateProfile ID for the governed operation
     * @param evaluationInstant the explicit evaluation instant; rules must not read an implicit clock
     * @return the evaluation result
     */
    EvaluationResult evaluate(
            DeploymentPolicySnapshot snapshot,
            CertificateProfileId profileId,
            Instant evaluationInstant);
}
