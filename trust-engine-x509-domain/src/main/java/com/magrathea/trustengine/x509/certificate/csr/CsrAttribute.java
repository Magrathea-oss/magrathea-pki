package com.magrathea.trustengine.x509.certificate.csr;

import java.util.List;

/**
 * An attribute from a PKCS#10 CSR.
 */
public record CsrAttribute(
        String oid,
        List<byte[]> values) {
}
