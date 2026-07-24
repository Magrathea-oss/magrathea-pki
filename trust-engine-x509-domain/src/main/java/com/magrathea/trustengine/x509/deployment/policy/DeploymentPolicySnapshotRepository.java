package com.magrathea.trustengine.x509.deployment.policy;

import java.util.List;
import java.util.Optional;

public interface DeploymentPolicySnapshotRepository {

    DeploymentPolicySnapshot store(DeploymentPolicySnapshot snapshot);

    Optional<DeploymentPolicySnapshot> findById(DeploymentPolicyId policyId);

    List<DeploymentPolicySnapshot> findAll();

    boolean delete(DeploymentPolicyId policyId);
}
