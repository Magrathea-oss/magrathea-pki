package com.magrathea.trustengine.application.x509.certificate.issuance.profile;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException.Reason;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import reactor.core.publisher.Mono;

/** Pins one admitted issuer profile and the active policy decision before any PKI signing. */
public final class SelectIssuerSigningProfileUseCase {
    private final IssuerSigningProfileCatalog profiles;
    private final IssuerSigningPolicyPort policy;
    private final Clock clock;

    public SelectIssuerSigningProfileUseCase(IssuerSigningProfileCatalog profiles, IssuerSigningPolicyPort policy,
            Clock clock) {
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.policy = Objects.requireNonNull(policy, "policy");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Mono<Selection> select(SigningKeyReference key, IssuerSigningPolicyPort.Operation operation) {
        return profiles.findFor(key)
                .switchIfEmpty(Mono.error(() -> new IssuerSigningProfileException(Reason.MISSING_PROFILE)))
                .flatMap(profile -> authorize(key, operation, profile));
    }

    public Mono<Selection> authorize(SigningKeyReference key, IssuerSigningPolicyPort.Operation operation,
            IssuerSigningProfile profile) {
        Instant evaluatedAt = clock.instant();
        return Mono.defer(() -> policy.evaluate(key, operation, profile, evaluatedAt))
                .onErrorMap(failure -> new IssuerSigningProfileException(Reason.POLICY_UNAVAILABLE, failure))
                .switchIfEmpty(Mono.error(() -> new IssuerSigningProfileException(Reason.POLICY_UNAVAILABLE)))
                .map(decision -> {
                    if (!decision.allowed()) throw new IssuerSigningProfileException(Reason.PROFILE_DENIED);
                    return new Selection(profile, decision.policyId(), evaluatedAt);
                });
    }

    public record Selection(IssuerSigningProfile profile, DeploymentPolicyId policyId, Instant evaluatedAt) {
        public Selection {
            Objects.requireNonNull(profile, "profile");
            Objects.requireNonNull(policyId, "policyId");
            Objects.requireNonNull(evaluatedAt, "evaluatedAt");
        }
    }
}
