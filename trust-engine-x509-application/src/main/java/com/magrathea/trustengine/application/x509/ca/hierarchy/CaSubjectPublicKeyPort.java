package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import reactor.core.publisher.Mono;

/** Resolves the DER SubjectPublicKeyInfo for a PKI-owned CA key reference. */
@FunctionalInterface
public interface CaSubjectPublicKeyPort {

    /**
     * Resolves the public-key document associated with the opaque PKI key reference.
     *
     * @param keyReference the PKI-owned reference to the CA signing key
     * @return DER SubjectPublicKeyInfo bytes, or an error if the key cannot be resolved
     */
    Mono<byte[]> subjectPublicKeyInfo(SigningKeyReference keyReference);
}
