package com.magrathea.trustengine.infrastructure.x509.deployment.policy.inmemory;

import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicySnapshotRepositoryPort;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * In-memory implementation of {@link DeploymentPolicySnapshotRepositoryPort}.
 *
 * <p>Thread-safe via {@link ConcurrentHashMap}. Suitable for testing and single-node
 * deployments where persistence across restarts is not required.
 */
public final class InMemoryDeploymentPolicySnapshotRepository
        implements DeploymentPolicySnapshotRepositoryPort {

    private final Map<DeploymentPolicyId, DeploymentPolicySnapshot> store = new ConcurrentHashMap<>();

    @Override
    public Mono<DeploymentPolicySnapshot> store(final DeploymentPolicySnapshot snapshot) {
        return Mono.fromSupplier(() -> {
            if (snapshot == null) {
                throw new IllegalArgumentException("snapshot must not be null");
            }
            store.put(snapshot.policyId(), snapshot);
            return snapshot;
        });
    }

    @Override
    public Mono<DeploymentPolicySnapshot> findById(final DeploymentPolicyId policyId) {
        return Mono.defer(() -> {
            if (policyId == null) {
                return Mono.error(new IllegalArgumentException("policyId must not be null"));
            }
            return Mono.justOrEmpty(store.get(policyId));
        });
    }

    @Override
    public Flux<DeploymentPolicySnapshot> findAll() {
        return Flux.defer(() -> Flux.fromIterable(List.copyOf(store.values())));
    }

    @Override
    public Mono<Boolean> delete(final DeploymentPolicyId policyId) {
        return Mono.fromSupplier(() -> {
            if (policyId == null) {
                throw new IllegalArgumentException("policyId must not be null");
            }
            return store.remove(policyId) != null;
        });
    }
}
