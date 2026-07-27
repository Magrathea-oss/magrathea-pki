package com.magrathea.trustengine.x509.certificate.csr;

/**
 * Request to parse a PKCS#10 CSR from raw PEM or DER bytes.
 */
public record CsrParsingRequest(
        byte[] rawBytes) {
}
