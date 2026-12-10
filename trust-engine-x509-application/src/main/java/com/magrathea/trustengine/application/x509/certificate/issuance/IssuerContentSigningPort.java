package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import reactor.core.publisher.Mono;

/**
 * PKI-owned outbound boundary for signing the encoded bytes of an issuer document.
 * Implementations resolve the opaque PKI key reference through the PKI-to-Key-Management ACL.
 */
@FunctionalInterface
public interface IssuerContentSigningPort {
    Mono<byte[]> sign(SigningKeyReference keyReference, byte[] tbsDer, IssuerSignatureSuite suite);

    default Mono<byte[]> signBound(SigningKeyReference keyReference, byte[] tbsDer, IssuerSignatureSuite suite,
            byte[] expectedPublicKeyInfo) {
        return Mono.error(new UnsupportedOperationException("The selected issuer signer cannot verify a key binding"));
    }
}
