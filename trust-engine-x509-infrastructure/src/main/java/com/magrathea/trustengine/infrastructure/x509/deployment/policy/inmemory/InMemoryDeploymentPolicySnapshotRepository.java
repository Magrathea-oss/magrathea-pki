package com.magrathea.trustengine.infrastructure.x509.deployment.policy.inmemory;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshotRepository;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory implementation of {@link DeploymentPolicySnapshotRepository}.
 *
 * <p>Thread-safe via {@link ConcurrentHashMap}. Suitable for testing and single-node
 * deployments where persistence across restarts is not required.
 */
public final class InMemoryDeploymentPolicySnapshotRepository
        implements DeploymentPolicySnapshotRepository {

    private final Map<DeploymentPolicyId, DeploymentPolicySnapshot> store = new ConcurrentHashMap<>();

    @Override
    public DeploymentPolicySnapshot store(final DeploymentPolicySnapshot snapshot) {
        if (snapshot == null) {
            throw new IllegalArgumentException("snapshot must not be null");
        }
        store.put(snapshot.policyId(), snapshot);
        return snapshot;
    }

    @Override
    public Optional<DeploymentPolicySnapshot> findById(final DeploymentPolicyId policyId) {
        if (policyId == null) {
            throw new IllegalArgumentException("policyId must not be null");
        }
        return Optional.ofNullable(store.get(policyId));
    }

    @Override
    public List<DeploymentPolicySnapshot> findAll() {
        return List.copyOf(store.values());
    }

    @Override
    public boolean delete(final DeploymentPolicyId policyId) {
        if (policyId == null) {
            throw new IllegalArgumentException("policyId must not be null");
        }
        return store.remove(policyId) != null;
    }
}
