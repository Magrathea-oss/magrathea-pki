package com.magrathea.trustengine.x509.certificate.csr;

/**
 * SubjectPublicKeyInfo from a PKCS#10 CSR.
 * Contains the algorithm identifier and DER-encoded public key bytes.
 */
public record SubjectPublicKeyInfo(
        String algorithm,
        byte[] derEncodedBytes) {
}
