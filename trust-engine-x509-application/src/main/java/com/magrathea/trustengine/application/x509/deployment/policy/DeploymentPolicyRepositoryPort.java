package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import java.util.List;
import java.util.Optional;

/**
 * Port interface for deployment-policy snapshot persistence.
 *
 * <p>Wraps the domain {@code DeploymentPolicySnapshotRepository} for use-case access.
 */
public interface DeploymentPolicyRepositoryPort {

    DeploymentPolicySnapshot store(DeploymentPolicySnapshot snapshot);

    Optional<DeploymentPolicySnapshot> findById(DeploymentPolicyId policyId);

    List<DeploymentPolicySnapshot> findAll();

    boolean delete(DeploymentPolicyId policyId);
}
