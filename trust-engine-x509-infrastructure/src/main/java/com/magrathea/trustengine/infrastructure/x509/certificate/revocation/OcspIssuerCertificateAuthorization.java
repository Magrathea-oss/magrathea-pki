package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;

final class OcspIssuerCertificateAuthorization {

    private OcspIssuerCertificateAuthorization() {}

    static void requireSigningCa(X509CertificateHolder issuer) {
        Extension constraintsExtension = issuer.getExtension(Extension.basicConstraints);
        if (constraintsExtension == null || !constraintsExtension.isCritical()) {
            throw new IllegalArgumentException("OCSP responder issuer must be a critical CA certificate");
        }
        BasicConstraints constraints = BasicConstraints.fromExtensions(issuer.getExtensions());
        if (constraints == null || !constraints.isCA()) {
            throw new IllegalArgumentException("OCSP responder issuer must be a critical CA certificate");
        }
        requireCertificateSigningUsage(issuer);
    }

    private static void requireCertificateSigningUsage(X509CertificateHolder issuer) {
        if (issuer.getExtension(Extension.keyUsage) == null) {
            return;
        }
        KeyUsage usage = KeyUsage.fromExtensions(issuer.getExtensions());
        if (usage == null || !usage.hasUsages(KeyUsage.keyCertSign)) {
            throw new IllegalArgumentException("OCSP responder issuer key usage must allow certificate signing");
        }
    }
}
