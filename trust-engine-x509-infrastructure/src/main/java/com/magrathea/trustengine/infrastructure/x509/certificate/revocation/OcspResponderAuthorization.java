package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

final class OcspResponderAuthorization {

    private OcspResponderAuthorization() {}

    static void requireAuthorized(X509CertificateHolder issuer, X509CertificateHolder responder) {
        OcspIssuerCertificateAuthorization.requireSigningCa(issuer);
        requireCriticalOcspSigningUsage(responder);
        requireDigitalSignatureUsage(responder);
        requireIssuerSignature(issuer, responder);
    }

    private static void requireCriticalOcspSigningUsage(X509CertificateHolder responder) {
        Extension extension = responder.getExtension(Extension.extendedKeyUsage);
        if (extension == null || !extension.isCritical()) {
            throw new IllegalArgumentException("delegated responder requires critical id-kp-OCSPSigning usage");
        }
        ExtendedKeyUsage usage = ExtendedKeyUsage.fromExtensions(responder.getExtensions());
        if (usage == null || !usage.hasKeyPurposeId(KeyPurposeId.id_kp_OCSPSigning)) {
            throw new IllegalArgumentException("delegated responder requires critical id-kp-OCSPSigning usage");
        }
        BasicConstraints constraints = BasicConstraints.fromExtensions(responder.getExtensions());
        if (constraints != null && constraints.isCA()) {
            throw new IllegalArgumentException("delegated OCSP responder must not be a CA");
        }
    }

    private static void requireDigitalSignatureUsage(X509CertificateHolder responder) {
        if (responder.getExtension(Extension.keyUsage) == null) {
            throw new IllegalArgumentException("delegated responder requires digitalSignature key usage");
        }
        KeyUsage usage = KeyUsage.fromExtensions(responder.getExtensions());
        if (usage == null || !usage.hasUsages(KeyUsage.digitalSignature)) {
            throw new IllegalArgumentException("delegated responder requires digitalSignature key usage");
        }
    }

    private static void requireIssuerSignature(X509CertificateHolder issuer, X509CertificateHolder responder) {
        try {
            responder.isSignatureValid(new JcaContentVerifierProviderBuilder().build(issuer));
        } catch (Exception invalidSignature) {
            throw new IllegalArgumentException("responder certificate signature is not valid under its issuer", invalidSignature);
        }
    }
}
