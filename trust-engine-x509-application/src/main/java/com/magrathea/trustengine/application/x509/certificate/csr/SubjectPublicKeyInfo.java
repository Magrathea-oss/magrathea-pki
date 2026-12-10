package com.magrathea.trustengine.application.x509.certificate.csr;

/** SubjectPublicKeyInfo protocol data extracted from a PKCS#10 document. */
public record SubjectPublicKeyInfo(String algorithm, byte[] derEncodedBytes) {

    public SubjectPublicKeyInfo {
        derEncodedBytes = derEncodedBytes == null ? null : derEncodedBytes.clone();
    }

    @Override
    public byte[] derEncodedBytes() {
        return derEncodedBytes == null ? null : derEncodedBytes.clone();
    }
}
