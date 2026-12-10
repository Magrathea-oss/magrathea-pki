package com.magrathea.trustengine.application.x509.certificate.csr;

import java.util.List;

/** Parsed PKCS#10 protocol document returned by the CSR parsing boundary. */
public record CertificateSigningRequest(
        String subject,
        SubjectPublicKeyInfo publicKey,
        List<CsrAttribute> attributes,
        List<CsrExtension> extensions,
        List<String> subjectAlternativeNames) {

    public CertificateSigningRequest {
        attributes = List.copyOf(attributes);
        extensions = List.copyOf(extensions);
        subjectAlternativeNames = List.copyOf(subjectAlternativeNames);
    }
}
