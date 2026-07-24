package com.magrathea.trustengine.infrastructure.x509.deployment.policy;

import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyEvaluationPort;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;
import com.magrathea.trustengine.x509.deployment.policy.PolicyEvaluator;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;

/**
 * Outbound adapter that wraps the domain {@link PolicyEvaluator} behind the application
 * {@link DeploymentPolicyEvaluationPort}.
 *
 * <p>On each {@link #evaluate} call, constructs a fresh {@code PolicyEvaluator} from the
 * snapshot's {@code validatorCatalog()} and delegates evaluation to the domain evaluator.
 * The {@code evaluationInstant} parameter is accepted for future clock-bound semantics but
 * is not yet passed to the domain evaluator.
 *
 * <p>Adapter follows: extract → delegate → response.
 */
public final class PolicyEvaluatorAdapter implements DeploymentPolicyEvaluationPort {

    @Override
    public EvaluationResult evaluate(
            final DeploymentPolicySnapshot snapshot,
            final CertificateProfileId profileId,
            final Instant evaluationInstant) {
        // extract: snapshot and profileId are already extracted parameters
        // delegate: create PolicyEvaluator from snapshot's validatorCatalog and delegate
        final PolicyEvaluator evaluator = new PolicyEvaluator(snapshot.validatorCatalog());
        final EvaluationResult result = evaluator.evaluate(snapshot, profileId);
        // response: return the domain result directly
        return result;
    }
}
