package com.magrathea.trustengine.application.x509.certificate.revocation.ocsp;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import reactor.core.publisher.Mono;

/** Read boundary for admitted deployment profiles scoped to managed responder keys. */
@FunctionalInterface
public interface OcspSigningProfiles {
    Mono<OcspSigningProfile> findFor(SigningKeyReference responderKey);
}
