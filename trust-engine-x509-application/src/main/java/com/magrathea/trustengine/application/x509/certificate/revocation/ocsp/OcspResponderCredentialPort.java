package com.magrathea.trustengine.application.x509.certificate.revocation.ocsp;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.util.Objects;
import reactor.core.publisher.Mono;

/** Reads the issuer-scoped delegated responder credential and its opaque managed key reference. */
@FunctionalInterface
public interface OcspResponderCredentialPort {
    Mono<Credential> findFor(CaId issuer);

    record Credential(SigningKeyReference signingKey, byte[] issuerCertificate, byte[] responderCertificate) {
        public Credential {
            Objects.requireNonNull(signingKey, "signingKey");
            issuerCertificate = issuerCertificate.clone();
            responderCertificate = responderCertificate.clone();
        }

        @Override
        public byte[] issuerCertificate() {
            return issuerCertificate.clone();
        }

        @Override
        public byte[] responderCertificate() {
            return responderCertificate.clone();
        }
    }
}
