package com.magrathea.trustengine.x509.certificate.csr;

/**
 * An extension extracted from a PKCS#10 CSR attribute.
 */
public record CsrExtension(
        String oid,
        boolean critical,
        byte[] value) {
}
