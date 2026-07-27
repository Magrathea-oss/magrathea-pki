package com.magrathea.trustengine.x509.certificate.csr;

import java.util.List;

/**
 * A parsed PKCS#10 Certificate Signing Request.
 */
public record CertificateSigningRequest(
        String subject,
        SubjectPublicKeyInfo publicKey,
        List<CsrAttribute> attributes,
        List<CsrExtension> extensions) {
}
