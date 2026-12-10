package com.magrathea.trustengine.application.x509.certificate.issuance.profile;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.time.Instant;
import java.util.Objects;
import reactor.core.publisher.Mono;

/** Reads the governing deployment policy decision for this exact issuer profile and operation. */
@FunctionalInterface
public interface IssuerSigningPolicyPort {
    Mono<Decision> evaluate(SigningKeyReference signingKey, Operation operation, IssuerSigningProfile profile,
            Instant evaluationInstant);

    enum Operation {
        CERTIFICATE_ISSUANCE,
        CRL_SIGNING,
        OCSP_RESPONSE
    }

    record Decision(DeploymentPolicyId policyId, boolean allowed) {
        public Decision {
            Objects.requireNonNull(policyId, "policyId");
        }
    }
}
