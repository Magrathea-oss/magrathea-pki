package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspResponderCredentialPort.Credential;
import java.io.IOException;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.cert.X509CertificateHolder;

/** Parses and validates the certificate chain of a delegated OCSP responder. */
record OcspResponderCertificates(X509CertificateHolder issuer, X509CertificateHolder responder) {
    static OcspResponderCertificates read(Credential credential) throws IOException {
        var issuer = new X509CertificateHolder(credential.issuerCertificate());
        var responder = new X509CertificateHolder(credential.responderCertificate());
        if (issuer.equals(responder) || !responder.getIssuer().equals(issuer.getSubject())) {
            throw new IllegalArgumentException("responder certificate must be delegated by the issuer");
        }
        OcspResponderAuthorization.requireAuthorized(issuer, responder);
        return new OcspResponderCertificates(issuer, responder);
    }

    void requireValidAt(Instant producedAt) {
        Date instant = Date.from(producedAt);
        if (!issuer.isValidOn(instant) || !responder.isValidOn(instant)) {
            throw new IllegalArgumentException("OCSP issuer and responder certificates must be valid at producedAt");
        }
    }
}
