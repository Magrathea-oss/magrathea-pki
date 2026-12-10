package com.magrathea.trustengine.application.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Application-owned boundary for immutable deployment-policy snapshot storage.
 *
 * <p>Singular operations use {@link Mono}; listing uses {@link Flux}. The domain owns
 * snapshot identity and semantics, while infrastructure owns storage.
 *
 * <p>Traceability: UC-X509-DEPLOYMENT-POLICY; feature
 * {@code features/x509/deployment-policy-snapshots.feature}; ARC42 requirements
 * {@code REQ-X509-DEPLOYMENT-POLICY-005} and
 * {@code REQ-X509-DEPLOYMENT-POLICY-007}.
 */
public interface DeploymentPolicySnapshotRepositoryPort {
    Mono<DeploymentPolicySnapshot> store(DeploymentPolicySnapshot snapshot);

    Mono<DeploymentPolicySnapshot> findById(DeploymentPolicyId policyId);

    Flux<DeploymentPolicySnapshot> findAll();

    Mono<Boolean> delete(DeploymentPolicyId policyId);
}
