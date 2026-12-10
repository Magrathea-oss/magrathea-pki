package com.magrathea.trustengine.application.x509.certificate.issuance.profile;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import reactor.core.publisher.Mono;

/** Read boundary for the configured issuer profile attached to a PKI signing key reference. */
@FunctionalInterface
public interface IssuerSigningProfileCatalog {
    Mono<IssuerSigningProfile> findFor(SigningKeyReference keyReference);
}
