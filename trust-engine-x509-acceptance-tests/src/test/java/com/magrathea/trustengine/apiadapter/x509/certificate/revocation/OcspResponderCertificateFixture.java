package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspResponderCredentialPort.Credential;
import com.magrathea.trustengine.infrastructure.x509.certificate.IssuerAlgorithmIdentifiers;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;

final class OcspResponderCertificateFixture {

    private OcspResponderCertificateFixture() {}

    static Certificates issue(ManagedRevocationKeys keys, Instant now) throws Exception {
        var root = keys.issuer(RevocationCucumberConfiguration.ROOT_CA_ID);
        var delegate = keys.generate("CN=Magrathea OCSP Responder,O=Magrathea PKI");
        var issuerKey = keys.publicKey(root);
        var responderKey = keys.publicKey(delegate);
        Date notBefore = Date.from(now.minus(1, ChronoUnit.DAYS));
        Date notAfter = Date.from(now.plus(365, ChronoUnit.DAYS));
        X500Name issuerName = new X500Name(RevocationCucumberConfiguration.ROOT_CA_ISSUER);
        X500Name responderName = new X500Name("CN=Magrathea OCSP Responder,O=Magrathea PKI");
        JcaX509ExtensionUtils extensions = new JcaX509ExtensionUtils();
        ContentSigner issuerSigner = certificationSigner(keys, root.signingKey());
        X509CertificateHolder issuer = new JcaX509v3CertificateBuilder(
                issuerName, BigInteger.ONE, notBefore, notAfter, issuerName, issuerKey)
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(2))
                .addExtension(Extension.keyUsage, true,
                        new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature))
                .addExtension(Extension.subjectKeyIdentifier, false,
                        extensions.createSubjectKeyIdentifier(issuerKey))
                .build(issuerSigner);
        ContentSigner responderSigner = certificationSigner(keys, root.signingKey());
        X509CertificateHolder responder = new JcaX509v3CertificateBuilder(
                issuerName, BigInteger.TWO, notBefore, notAfter, responderName, responderKey)
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                .addExtension(Extension.extendedKeyUsage, true,
                        new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning))
                .addExtension(Extension.authorityKeyIdentifier, false,
                        extensions.createAuthorityKeyIdentifier(issuerKey))
                .build(responderSigner);
        return new Certificates(issuer, responder,
                new Credential(delegate.signingKey(), issuer.getEncoded(), responder.getEncoded()));
    }

    private static ContentSigner certificationSigner(ManagedRevocationKeys keys, SigningKeyReference root) {
        var suite = IssuerSignatureSuite.ECDSA_WITH_SHA256;
        return new ContentSigner() {
            private final ByteArrayOutputStream tbs = new ByteArrayOutputStream();

            @Override
            public AlgorithmIdentifier getAlgorithmIdentifier() {
                return IssuerAlgorithmIdentifiers.forSuite(suite);
            }

            @Override
            public OutputStream getOutputStream() {
                return tbs;
            }

            @Override
            public byte[] getSignature() {
                return keys.signer().sign(root, tbs.toByteArray(), suite).block(Duration.ofSeconds(10));
            }
        };
    }

    record Certificates(X509CertificateHolder issuerCertificate, X509CertificateHolder responderCertificate,
            Credential credential) {}
}
