package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.util.Objects;
import reactor.core.publisher.Mono;

/** Reads the issuer identity and public-key document for the CA generating a CRL. */
@FunctionalInterface
public interface CrlSigningIssuerPort {
    Mono<Issuer> find(CaId caId);

    record Issuer(String distinguishedName, SigningKeyReference signingKey, byte[] subjectPublicKeyInfo) {
        public Issuer {
            Objects.requireNonNull(distinguishedName, "distinguishedName");
            Objects.requireNonNull(signingKey, "signingKey");
            subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
        }

        @Override
        public byte[] subjectPublicKeyInfo() {
            return subjectPublicKeyInfo.clone();
        }
    }
}
